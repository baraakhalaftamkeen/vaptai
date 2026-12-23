"""Attack-path edges with deterministic, model-free promotion (ported from DarkMoon's
``edge_verifier``).

[[capability_chain]] says what escalation is *possible*. This module looks backwards over
the findings that were actually proven and builds EDGES between them along the capability
hop graph (finding A grants a capability that hops to a capability granted by finding B).
Each edge is then QUALIFIED purely from the record — never a model call:

  evidence_backed  A was proven before B (ordering holds) AND a concrete value A produced
                   (an extracted secret/credential/token) appears in B's evidence — i.e. the
                   record shows A's output actually fed B.
  possible         the hop is real and both findings are proven, but nothing in the record
                   demonstrates the flow (no shared value, or the consumer precedes the
                   producer). A hypothesis, never ranked as proof.

A multi-step path is labelled by its WEAKEST edge: one unproven hop makes the whole path
only ``possible``. Honest by construction — we never promote a chain the evidence doesn't
support.
"""
from __future__ import annotations

import json as _json

from . import capability_chain as _cc

_HOP_SET = {(f, t) for f, t, _ in _cc.HOPS}
_HOP_WHY = {(f, t): w for f, t, w in _cc.HOPS}

# Observation keys whose value is something the finding PRODUCED (an attacker now holds it).
_PRODUCER_KEYS = (
    "extracted", "extracted_data", "exfiltrated", "secret", "flag", "loot", "dumped",
    "token", "credential", "password", "hash", "signing_key", "api_key", "value",
)
_MIN_VALUE_LEN = 6          # ignore short/accidental matches


def _proven_findings(db, run_id: str) -> list[dict]:
    """Proven findings with their granted capabilities, produced values, and an evidence
    blob to search for consumed values."""
    from sqlalchemy import select
    from vapt_persistence.models import Finding, FindingObservation

    out: list[dict] = []
    findings = db.execute(select(Finding).where(Finding.run_id == run_id)).scalars().all()
    for f in findings:
        enr = f.enrichment if isinstance(f.enrichment, dict) else {}
        if not _cc._proven(f, enr):
            continue
        obs = db.execute(
            select(FindingObservation).where(FindingObservation.finding_id == f.id)
        ).scalars().all()
        caps: set[str] = set()
        produced: set[str] = set()
        blob_parts: list[str] = []
        for o in obs:
            d = o.detail if isinstance(o.detail, dict) else {}
            caps |= _cc.grants_for(f.title or "", d)
            blob_parts.append(_json.dumps(d, default=str))
            for k in _PRODUCER_KEYS:
                v = d.get(k)
                if isinstance(v, str) and len(v.strip()) >= _MIN_VALUE_LEN:
                    produced.add(v.strip())
        if not obs:
            caps |= _cc.grants_for(f.title or "", {})
        out.append({
            "finding_id": f.id,
            "title": (enr.get("human_title") or f.title or ""),
            "severity": f.severity,
            "caps": caps,
            "produced": produced,
            "evidence_blob": "\n".join(blob_parts),
            "created_at": f.created_at,
        })
    return out


def qualify_edge(src: dict, dst: dict) -> tuple[str, str]:
    """Deterministic verdict for an edge src→dst. Returns (verdict, reason). No model call."""
    # Ordering: the consumer cannot precede the producer in time.
    if src["created_at"] and dst["created_at"] and dst["created_at"] < src["created_at"]:
        return "possible", "consumer_precedes_producer"
    # Value attribution: a concrete value src produced appears in dst's evidence.
    blob = dst["evidence_blob"] or ""
    for v in src["produced"]:
        if v and v in blob:
            return "evidence_backed", f"observed_flow: value from source appears in consumer evidence"
    return "possible", "no_shared_value"


def build_edges(db, run_id: str) -> list[dict]:
    """All capability-hop edges between proven findings, each with a model-free verdict."""
    findings = _proven_findings(db, run_id)
    edges: list[dict] = []
    seen: set[tuple] = set()
    for a in findings:
        for b in findings:
            if a["finding_id"] == b["finding_id"]:
                continue
            for ca in a["caps"]:
                for cb in b["caps"]:
                    if (ca, cb) not in _HOP_SET:
                        continue
                    key = (a["finding_id"], b["finding_id"], ca, cb)
                    if key in seen:
                        continue
                    seen.add(key)
                    verdict, reason = qualify_edge(a, b)
                    edges.append({
                        "src_finding_id": a["finding_id"], "src_title": a["title"],
                        "dst_finding_id": b["finding_id"], "dst_title": b["title"],
                        "from_cap": ca, "to_cap": cb,
                        "rationale": _HOP_WHY.get((ca, cb), ""),
                        "verdict": verdict, "reason": reason,
                    })
    edges.sort(key=lambda e: (e["verdict"] != "evidence_backed", e["from_cap"], e["to_cap"]))
    return edges


def build_paths(db, run_id: str, *, max_hops: int = 4) -> list[dict]:
    """Chain edges into multi-step paths (finding→finding→…), each labelled by its WEAKEST
    edge. Capped at ``max_hops`` to bound the search."""
    edges = build_edges(db, run_id)
    by_src: dict[str, list[dict]] = {}
    for e in edges:
        by_src.setdefault(e["src_finding_id"], []).append(e)

    paths: list[dict] = []

    def _walk(node: str, chain: list[dict], visited: set[str]):
        extended = False
        for e in by_src.get(node, []):
            if e["dst_finding_id"] in visited or len(chain) >= max_hops:
                continue
            extended = True
            _walk(e["dst_finding_id"], chain + [e], visited | {e["dst_finding_id"]})
        if not extended and chain:
            weakest = ("evidence_backed" if all(e["verdict"] == "evidence_backed" for e in chain)
                       else "possible")
            paths.append({
                "verdict": weakest,
                "hops": chain,
                "steps": [chain[0]["src_title"], *[e["dst_title"] for e in chain]],
                "length": len(chain),
            })

    starts = {e["src_finding_id"] for e in edges} - {e["dst_finding_id"] for e in edges}
    for s in (starts or {e["src_finding_id"] for e in edges}):
        _walk(s, [], {s})
    # Longest, most-proven first.
    paths.sort(key=lambda p: (p["verdict"] != "evidence_backed", -p["length"]))
    return paths
