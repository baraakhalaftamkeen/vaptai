"""Finding enrichment + severity calibration — shared by the API (on-demand) and the
validate graph node (eager, whole-run).

Produces the human-readable view of a finding — a clear title, description, impact, steps
to reproduce, remediation and an evidence summary — and a *calibrated* severity. It is
catalog-first and offline-safe: the deterministic layer ([[finding_catalog]]) always yields
a sane result, and the LLM only refines wording and re-rates severity when a gateway is
reachable (the reporting model times out often, so nothing may depend on it).

`generate_enrichment()` returns `(enrichment: dict, severity: str, rationale: str)`.
"""
from __future__ import annotations

import json as _json
import re

from . import finding_catalog as _cat

_SEV = ("info", "low", "medium", "high", "critical")

_IMPACT_BY_SEV = {
    "critical": "Exploitation could lead to full compromise, large-scale data exposure or takeover.",
    "high": "Could allow significant unauthorized access or data exposure if exploited.",
    "medium": "Could aid further exploitation or cause moderate data exposure.",
    "low": "A minor weakness that provides limited information or slightly weakens defenses.",
    "info": "Informational — documents the target's configuration or behavior; no direct risk.",
}


def _obs_pairs(observations) -> list[tuple[str, dict]]:
    out = []
    for o in observations or []:
        tool = getattr(o, "source_tool", None) or (o.get("source_tool") if isinstance(o, dict) else "")
        detail = getattr(o, "detail", None)
        if detail is None and isinstance(o, dict):
            detail = o.get("detail")
        out.append((str(tool or "scanner"), detail if isinstance(detail, dict) else {}))
    return out


def _first_target(pairs: list[tuple[str, dict]]) -> str:
    for _tool, d in pairs:
        for k in ("url", "path", "host", "endpoint"):
            if d.get(k):
                return str(d[k])
    return ""


def _evidence_summary(pairs: list[tuple[str, dict]]) -> str:
    lines: list[str] = []
    for tool, d in pairs:
        parts = []
        for k in ("url", "path", "host", "method", "param", "parameter", "class",
                  "category", "evidence", "reason", "info", "cwe", "message", "detail"):
            v = d.get(k)
            if v:
                if isinstance(v, (dict, list)):
                    v = _json.dumps(v, default=str)[:200]
                parts.append(f"{k}: {v}")
        if parts:
            lines.append(f"[{tool}] {'; '.join(parts)}")
        elif d:
            lines.append(f"[{tool}] {_json.dumps(d, default=str)[:300]}")
    return "\n".join(lines) if lines else "No detailed evidence recorded."


def _repro(pairs: list[tuple[str, dict]], target: str) -> str:
    if not pairs:
        return "No specific reproduction steps available. Review the raw evidence."
    _tool, d = pairs[0]
    url = d.get("url") or d.get("path") or d.get("host") or target or ""
    method = str(d.get("method", "") or "")
    param = d.get("param") or d.get("parameter") or ""
    steps = []
    steps.append(f"1. Target: {url}" if url else "1. Access the target application.")
    if method and method.upper() != "GET":
        steps.append(f"{len(steps)+1}. Send a {method.upper()} request to the endpoint.")
    if param:
        steps.append(f"{len(steps)+1}. Exercise the parameter: {param}")
    steps.append(f"{len(steps)+1}. Observe the response for the reported behavior (see Evidence).")
    return "\n".join(steps)


def deterministic_enrichment(title: str, severity: str, description: str,
                             observations) -> tuple[dict, str, str]:
    """Catalog-first enrichment with NO network. Returns (enrichment, severity, rationale)."""
    pairs = _obs_pairs(observations)
    ftype, entry = _cat.lookup(title, pairs[0][1] if pairs else None)
    target = _first_target(pairs)

    human = _cat.human_title(ftype, title)
    if entry:
        desc = entry.get("description") or description or human
        rec = entry.get("recommendation") or "Review the finding and apply appropriate controls."
        cal_sev = entry.get("severity") or (severity if severity in _SEV else "info")
        rationale = f"Catalog default for '{ftype}'."
    else:
        desc = description or f"{human} (detected on {target})." if target else (description or human)
        rec = "Review the finding details and apply appropriate security controls (OWASP guidance)."
        cal_sev = severity if severity in _SEV else "info"
        rationale = "No catalog entry; kept scanner severity."

    enrichment = {
        "human_title": human,
        "description": desc,
        "impact": _IMPACT_BY_SEV.get(cal_sev, _IMPACT_BY_SEV["info"]),
        "steps_to_reproduce": _repro(pairs, target),
        "recommendations": rec,
        "evidence_summary": _evidence_summary(pairs),
        "severity_rationale": rationale,
    }
    return enrichment, cal_sev, rationale


def _llm_refine(base: dict, title: str, severity: str, status: str, description: str,
                target_url: str, pairs: list[tuple[str, dict]], cal_sev: str,
                *, gateway=None, profile_id=None) -> tuple[dict, str, str] | None:
    """Ask the reporting model to clarify wording and re-rate severity. Returns
    (enrichment, severity, rationale) or None on any failure (caller keeps deterministic)."""
    try:
        if gateway is None:
            from vapt_llm import LLMGateway, profiles_from_env
            profiles = profiles_from_env()
            gateway = LLMGateway(profiles)
            profile_id = "reporting" if "reporting" in profiles else next(iter(profiles))
        obs_text = "\n".join(f"- [{t}] {_json.dumps(d, default=str)[:300]}" for t, d in pairs)
        prompt = (
            "You are a senior penetration tester writing a client finding. Rewrite it clearly "
            "and RE-RATE its severity honestly (do not inflate). Severity scale: "
            "info < low < medium < high < critical.\n\n"
            f"Title: {title}\nCurrent severity: {severity}\nSuggested severity: {cal_sev}\n"
            f"Status: {status}\nDescription: {description or '(none)'}\n"
            f"Target: {target_url or '(unknown)'}\n\nEvidence:\n{obs_text or '(none)'}\n\n"
            "Return JSON with: human_title, description (2-3 sentences), impact, "
            "steps_to_reproduce, recommendations, evidence_summary, severity (one of "
            "info/low/medium/high/critical), severity_rationale (one sentence)."
        )
        resp = gateway.invoke(
            profile_id=profile_id,
            messages=[{"role": "user", "content": prompt}],
            output_schema={
                "type": "object",
                "properties": {k: {"type": "string"} for k in (
                    "human_title", "description", "impact", "steps_to_reproduce",
                    "recommendations", "evidence_summary", "severity", "severity_rationale")},
                "required": ["human_title", "description", "impact", "steps_to_reproduce",
                             "recommendations", "evidence_summary", "severity"],
            },
        )
        parsed = getattr(resp, "parsed", None)
        if not isinstance(parsed, dict):
            return None
        sev = str(parsed.get("severity", "")).strip().lower()
        sev = sev if sev in _SEV else cal_sev
        enrichment = dict(base)
        for k in ("human_title", "description", "impact", "steps_to_reproduce",
                  "recommendations", "evidence_summary", "severity_rationale"):
            v = parsed.get(k)
            if isinstance(v, str) and v.strip():
                enrichment[k] = v.strip()
        return enrichment, sev, enrichment.get("severity_rationale", "LLM re-rated.")
    except Exception:
        return None


def generate_enrichment(title: str, severity: str, status: str, description: str,
                        target_url: str, observations, *, gateway=None, profile_id=None,
                        allow_llm: bool = True) -> tuple[dict, str, str]:
    """Full enrichment: deterministic catalog base, then LLM refine when reachable.
    Returns (enrichment_dict, calibrated_severity, rationale)."""
    base, cal_sev, rationale = deterministic_enrichment(title, severity, description, observations)
    if allow_llm:
        pairs = _obs_pairs(observations)
        refined = _llm_refine(base, title, severity, status, description, target_url,
                              pairs, cal_sev, gateway=gateway, profile_id=profile_id)
        if refined is not None:
            return refined
    return base, cal_sev, rationale


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def calibrate_run(db, run_id: str, *, gateway=None, llm_max: int = 10) -> dict:
    """Enrich EVERY finding of a run (clear title/description/reproduce) and recalibrate
    severity, persisting `enrichment` + the corrected `severity`. Deterministic for all
    findings (fast, offline-safe); the LLM refines at most `llm_max` findings (highest
    severity first), since the reporting model is slow and may time out. Returns counts."""
    from sqlalchemy import select
    from vapt_persistence.models import Finding, FindingObservation

    findings = db.execute(select(Finding).where(Finding.run_id == run_id)).scalars().all()
    # Highest severity first so the LLM budget goes to the findings that matter most.
    findings.sort(key=lambda f: _SEV_RANK.get(str(f.severity or "info").lower(), 0), reverse=True)

    enriched = 0
    sev_changes = 0
    llm_used = 0
    for f in findings:
        obs = db.execute(
            select(FindingObservation).where(FindingObservation.finding_id == f.id)
        ).scalars().all()
        allow_llm = gateway is not None and llm_used < llm_max
        try:
            enr, cal_sev, _rat = generate_enrichment(
                f.title or "", str(f.severity or "info"), str(f.status or ""),
                f.description or "", f.target_url or "", obs,
                gateway=gateway, allow_llm=allow_llm)
        except Exception:
            continue
        if allow_llm:
            llm_used += 1
        old_sev = str(f.severity or "info").lower()
        f.enrichment = enr
        if cal_sev in _SEV and cal_sev != old_sev:
            f.severity = cal_sev
            sev_changes += 1
        enriched += 1
    db.commit()
    return {"enriched": enriched, "severity_changes": sev_changes, "llm_refined": llm_used}
