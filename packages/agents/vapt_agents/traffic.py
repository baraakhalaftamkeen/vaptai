"""Traffic capture store — bind the exact request/response that proves a finding (the
testable core of ARTEX's recording proxy).

ARTEX runs a transparent MITM proxy that records every tool's HTTP exchange and binds it to
findings. The transparent-proxy frontend is infrastructure; the part that actually raises our
rigor is the EVIDENCE: a confirmed finding should carry the verbatim request + response that
proves it. This module is that store —

  * `capture_detail(...)`  builds a standardized observation detail (request/response/status/
    extracted) — the same keys `attack_path.qualify_edge` matches on, so a captured value that
    one finding produced and another consumed promotes the edge to evidence_backed.
  * `attach_capture(...)`  records that capture as a FindingObservation (proof on the finding;
    `enrichment.classify_proof` then reads request+response as a CONFIRMED proof class).
  * `record_capture(...)`  logs the exchange to the tamper-evident RunEvent ledger (so the
    traffic log itself is hash-chained — see ledger.verify_chain).
  * `traffic_log(...)`     returns the run's captured exchanges for the traffic view.

Our probes that already make HTTP (vapt_http_fetch / vapt_http_probe / the python probes)
call these to attach their evidence; a full transparent proxy can feed the same store later.
"""
from __future__ import annotations

_MAX_BLOB = 8000


def capture_detail(*, method: str, url: str, status_code: int | str = "",
                   request_text: str = "", response_text: str = "",
                   extracted: str | None = None, source_tool: str = "capture") -> dict:
    """A FindingObservation-shaped detail carrying the verbatim exchange. The request/response
    keys are exactly what the attack-path verifier and the proof classifier look for."""
    d: dict = {
        "method": method,
        "url": url,
        "status_code": status_code,
        "request": (request_text or "")[:_MAX_BLOB],
        "response": (response_text or "")[:_MAX_BLOB],
        "source_tool": source_tool,
    }
    if extracted:
        d["extracted"] = extracted
    return d


def attach_capture(db, finding_id: str, detail: dict):
    """Persist a capture as evidence on a finding (so it reads as confirmed proof)."""
    from vapt_persistence.models import FindingObservation
    obs = FindingObservation(finding_id=finding_id,
                             source_tool=str(detail.get("source_tool") or "capture"),
                             detail=detail)
    db.add(obs)
    db.flush()
    return obs


def record_capture(db, run_id: str, *, method: str, url: str, status_code: int | str = "",
                   request_text: str = "", response_text: str = "",
                   finding_id: str | None = None, source_tool: str | None = None):
    """Log an HTTP exchange to the hash-chained event ledger (metadata + bounded excerpts),
    so the traffic log is tamper-evident alongside the rest of the audit trail."""
    from vapt_persistence import ledger
    payload = {
        "method": method, "url": url, "status_code": status_code,
        "req_len": len(request_text or ""), "resp_len": len(response_text or ""),
        "response_excerpt": (response_text or "")[:1000],
        "finding_id": finding_id, "source_tool": source_tool,
    }
    return ledger.record_event(db, run_id, "traffic.capture", payload)


def traffic_log(db, run_id: str) -> list[dict]:
    """The run's captured HTTP exchanges, in order."""
    from sqlalchemy import select
    from vapt_persistence.models import RunEvent
    rows = db.execute(
        select(RunEvent)
        .where(RunEvent.run_id == run_id, RunEvent.kind == "traffic.capture")
        .order_by(RunEvent.seq)
    ).scalars().all()
    return [{"seq": r.seq, **(r.payload or {})} for r in rows]
