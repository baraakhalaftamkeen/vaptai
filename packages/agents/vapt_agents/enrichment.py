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

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_NVD_URL = "https://nvd.nist.gov/vuln/detail/{}"


def _find_cve(title: str, pairs: list[tuple[str, dict]]) -> str:
    """Best-effort CVE id from a finding's observation detail or its title."""
    for _tool, d in pairs or []:
        for k in ("cve", "cve_id", "cveid"):
            v = d.get(k)
            if isinstance(v, str):
                m = _CVE_RE.search(v)
                if m:
                    return m.group(0).upper()
        # some probes stash the CVE inside template/evidence strings
        for k in ("template", "evidence", "info", "name"):
            v = d.get(k)
            if isinstance(v, str):
                m = _CVE_RE.search(v)
                if m:
                    return m.group(0).upper()
    m = _CVE_RE.search(str(title or ""))
    return m.group(0).upper() if m else ""


def _cve_context(cve_id: str) -> dict:
    """NVD description + references for a CVE (cached 24h, offline-safe → {})."""
    if not cve_id:
        return {}
    try:
        from .cve import lookup_cve
        info = lookup_cve(cve_id) or {}
    except Exception:
        return {}
    if not info:
        return {}
    refs = list(info.get("references") or [])
    nvd = _NVD_URL.format(cve_id)
    if nvd not in refs:
        refs = [nvd, *refs]
    return {
        "cve_id": cve_id,
        "cvss": info.get("cvss"),
        "cvss_vector": info.get("vector") or "",
        "cve_severity": info.get("severity"),
        "cve_description": info.get("description") or "",
        "references": refs[:8],
    }

_IMPACT_BY_SEV = {
    "critical": "Exploitation could lead to full compromise, large-scale data exposure or takeover.",
    "high": "Could allow significant unauthorized access or data exposure if exploited.",
    "medium": "Could aid further exploitation or cause moderate data exposure.",
    "low": "A minor weakness that provides limited information or slightly weakens defenses.",
    "info": "Informational — documents the target's configuration or behavior; no direct risk.",
}


# --------------------------------------------------------------------------- #
# Proof-strength classification (false-positive gate)
#
# Status by DEMONSTRATED impact, not by observation (ported from the DarkMoon
# STATUS QUALIFICATION rubric + the ARTEX adversarial finding gate). The LLM may
# describe a finding but it can NEVER rate a weakly-proven one above the ceiling
# this deterministic layer sets — the model proposes, the code caps.
#
#   exploited    impact executed end-to-end (secret/flag/data extracted, command
#                run, access gained). No severity ceiling.
#   confirmed    impact demonstrated with a captured request + raw response, OR a
#                deterministic validator already set status="confirmed". No ceiling.
#   unconfirmed  a real lead whose impact was NOT demonstrated — a bare HTTP 200 /
#                reachable route, a differential response alone, a payload merely
#                reflected/stored in a response (not executed in a rendered sink),
#                a file served but not executed, or the mere presence of a key.
#                Reported, but severity is capped at "low".
# --------------------------------------------------------------------------- #

# Public-by-design secrets (publishable client-side tokens) — never a finding
# above info on their own.
_PUBLIC_SECRET_RE = re.compile(
    r"(pk_(?:live|test)_[A-Za-z0-9]+"            # Stripe publishable key
    r"|[0-9a-f]{8}@o\d+\.ingest(?:\.[a-z]+)?\.sentry\.io"  # Sentry DSN public part
    r"|\bNEXT_PUBLIC_[A-Z0-9_]+"                  # Next.js public env
    r"|\bAIza[0-9A-Za-z_\-]{20,}"                 # Google Maps / API web key
    r"|\bVITE_[A-Z0-9_]+)",                        # Vite public env
    re.IGNORECASE,
)

# Observation keys whose non-empty value means impact was actually executed.
_EXECUTION_KEYS = (
    "extracted", "extracted_data", "exfiltrated", "secret", "flag", "loot",
    "dumped", "dump", "rce_output", "command_output", "cmd_output", "proof_of_impact",
)
# Source tools that only fire when they demonstrated real impact.
_EXECUTION_TOOLS = ("impact_probe", "auth_bypass_probe", "auth_takeover_probe")
# Observation keys that carry a captured request/response pair (verbatim proof).
_REQ_KEYS = ("request", "raw_request", "req", "http_request")
_RESP_KEYS = ("response", "raw_response", "resp", "http_response")


def _nonempty(d: dict, keys) -> bool:
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}, 0):
            return True
    return False


def _has_public_secret(pairs: list[tuple[str, dict]]) -> bool:
    for _tool, d in pairs:
        blob = _json.dumps(d, default=str)
        if _PUBLIC_SECRET_RE.search(blob):
            # A public token is only a non-issue when it is the finding itself; if
            # execution proof also exists we keep the stronger class (handled by order).
            return True
    return False


def classify_proof(pairs: list[tuple[str, dict]], status: str) -> tuple[str, str]:
    """Return (proof_class, reason) from the observations + current status.

    Deterministic and offline. `target_response` content that is merely reflected
    back is treated as NON-authoritative — the target can echo anything, so a
    reflected payload is a lead, not a demonstration."""
    status = (status or "").strip().lower()
    # Strongest first.
    for tool, d in pairs:
        if tool in _EXECUTION_TOOLS and (d.get("evidence") or _nonempty(d, _EXECUTION_KEYS)):
            return "exploited", f"impact executed end-to-end ({tool})"
        if _nonempty(d, _EXECUTION_KEYS):
            return "exploited", "concrete data/secret extracted in evidence"
    if status == "confirmed":
        return "confirmed", "independently validated (status=confirmed)"
    for _tool, d in pairs:
        if _nonempty(d, _REQ_KEYS) and _nonempty(d, _RESP_KEYS):
            return "confirmed", "captured request + raw response on file"
        src = str(_tool or "")
        if ("verify" in src or "validate" in src) and (d.get("evidence") or d.get("confirmed")):
            return "confirmed", f"verification probe produced evidence ({src})"
    return "unconfirmed", "lead observed but impact not demonstrated"


def proof_ceiling(proof_class: str, pairs: list[tuple[str, dict]]) -> str:
    """The highest severity a finding of this proof class may hold."""
    if proof_class in ("exploited", "confirmed"):
        # A publicly-publishable client token, even when "confirmed" present, caps at low;
        # real execution (exploited) is never capped.
        if proof_class == "confirmed" and _has_public_secret(pairs):
            return "low"
        return "critical"
    # unconfirmed: a public-by-design secret is info, everything else capped at low.
    if _has_public_secret(pairs):
        return "info"
    return "low"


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

    # CVE-aware (offline): put the id in the title and seed an NVD reference link. The richer
    # NVD description/refs are attached in generate_enrichment (network path).
    cve_id = _find_cve(title, pairs)
    references: list[str] = []
    if cve_id:
        if cve_id not in human:
            human = f"{human} ({cve_id})"
        references = [_NVD_URL.format(cve_id)]

    enrichment = {
        "human_title": human,
        "description": desc,
        "impact": _IMPACT_BY_SEV.get(cal_sev, _IMPACT_BY_SEV["info"]),
        "steps_to_reproduce": _repro(pairs, target),
        "recommendations": rec,
        "evidence_summary": _evidence_summary(pairs),
        "severity_rationale": rationale,
        "cve_id": cve_id,
        "references": references,
    }
    return enrichment, cal_sev, rationale


def _llm_refine(base: dict, title: str, severity: str, status: str, description: str,
                target_url: str, pairs: list[tuple[str, dict]], cal_sev: str,
                *, gateway=None, profile_id=None, cve: dict | None = None,
                proof_class: str = "unconfirmed", proof_reason: str = "",
                ceiling: str = "critical") -> tuple[dict, str, str] | None:
    """Ask the reporting model to clarify wording and re-rate severity. Returns
    (enrichment, severity, rationale) or None on any failure (caller keeps deterministic)."""
    try:
        if gateway is None:
            from vapt_llm import LLMGateway, profiles_from_env
            profiles = profiles_from_env()
            gateway = LLMGateway(profiles)
            profile_id = "reporting" if "reporting" in profiles else next(iter(profiles))
        obs_text = "\n".join(f"- [{t}] {_json.dumps(d, default=str)[:300]}" for t, d in pairs)
        cve = cve or {}
        cve_block = ""
        if cve.get("cve_id"):
            cve_block = (
                f"\nThis finding corresponds to {cve['cve_id']}"
                + (f" (CVSS {cve['cvss']})" if cve.get("cvss") is not None else "")
                + ".\n"
                f"NVD description: {cve.get('cve_description') or '(unavailable)'}\n"
                "Put the vulnerability's human name followed by the CVE id in parentheses in "
                f"human_title, e.g. 'Remote code execution in <component> ({cve['cve_id']})'.\n"
            )
        prompt = (
            "You are a senior penetration tester writing a client-facing finding for a report. "
            "Rewrite it clearly and RE-RATE its severity honestly (do not inflate). "
            "Severity scale: info < low < medium < high < critical.\n\n"
            "STATUS QUALIFICATION — rate by DEMONSTRATED impact, not by observation:\n"
            "- EXPLOITED: impact executed end-to-end (data extracted / action performed / access gained).\n"
            "- CONFIRMED: impact demonstrated with an exact request + raw response + extracted data.\n"
            "- UNCONFIRMED: a real lead whose impact is NOT yet demonstrated. Still report it, but "
            "severity MUST be 'low' or 'info'.\n"
            "Keep a finding UNCONFIRMED (at its real, low severity) when the evidence is only: a bare "
            "HTTP 200 / reachable route (an SPA returns 200 on any path); a differential response "
            "alone; a payload merely reflected or stored in a response (XSS needs execution in a "
            "rendered sink, not an echo); a file served but not executed (no RCE); the mere presence "
            "of a key or client-side code; or a public-by-design secret (Stripe pk_, Sentry DSN, "
            "NEXT_PUBLIC_/Vite/Maps web keys) -> info.\n\n"
            "ADVERSARIAL CHECK — before writing a medium+ severity, argue the OPPOSITE on five axes "
            "and only keep the rating if it survives all five: (1) reachability — is the sink actually "
            "reachable by an attacker? (2) preconditions — what must already be true? (3) downstream "
            "controls — does auth/WAF/encoding stop it? (4) scope — is the affected data/role real? "
            "(5) simpler explanation — is this just expected behaviour? State measured impact with a "
            "denominator (e.g. 'read 1,000 of 1,000 user records') rather than a vague claim.\n\n"
            f"Deterministic proof assessment for THIS finding: {proof_class.upper()}"
            + (f" ({proof_reason})" if proof_reason else "")
            + f". The severity will be capped at '{ceiling}' regardless of what you return, so do not "
            "argue above it.\n\n"
            "TITLE RULES: human_title must be plain professional English that a non-expert reader "
            "understands. NO tool names, NO snake_case/underscores, NO raw scanner identifiers "
            "(e.g. not 'rest_bola_probe: bola_collection' and not just 'Mass assignment' — say what "
            "it means, like 'Any user can read every user record (broken object-level "
            "authorization)'). Keep it under ~90 characters.\n"
            f"{cve_block}\n"
            f"Raw title: {title}\nCurrent severity: {severity}\nSuggested severity: {cal_sev}\n"
            f"Status: {status}\nDescription: {description or '(none)'}\n"
            f"Target: {target_url or '(unknown)'}\n\nEvidence:\n{obs_text or '(none)'}\n\n"
            "Return JSON with: human_title, description (2-3 sentences, what it is and why it "
            "matters for THIS target), impact, steps_to_reproduce, recommendations, "
            "evidence_summary, severity (one of info/low/medium/high/critical), "
            "severity_rationale (one sentence that names the proof class)."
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
        # Ensure the CVE id survives in the LLM title even if the model dropped it.
        if cve.get("cve_id") and cve["cve_id"] not in enrichment.get("human_title", ""):
            enrichment["human_title"] = f"{enrichment.get('human_title', '').strip()} ({cve['cve_id']})".strip()
        return enrichment, sev, enrichment.get("severity_rationale", "LLM re-rated.")
    except Exception:
        return None


def generate_enrichment(title: str, severity: str, status: str, description: str,
                        target_url: str, observations, *, gateway=None, profile_id=None,
                        allow_llm: bool = True) -> tuple[dict, str, str]:
    """Full enrichment: deterministic catalog base, then LLM refine when reachable.
    Returns (enrichment_dict, calibrated_severity, rationale)."""
    base, cal_sev, rationale = deterministic_enrichment(title, severity, description, observations)
    pairs = _obs_pairs(observations)

    # Proof-strength gate: classify how well impact was demonstrated and derive the
    # severity CEILING. This runs on every finding (deterministic + LLM paths) so an
    # unconfirmed lead cannot be reported as high/critical no matter what the model says.
    _proof_class, _proof_reason = classify_proof(pairs, status)
    _ceiling = proof_ceiling(_proof_class, pairs)
    base["proof_class"] = _proof_class
    base["proof_basis"] = _proof_reason
    base["confidence"] = {"exploited": "high", "confirmed": "high",
                          "unconfirmed": "low"}.get(_proof_class, "low")

    # Catalog severity is the calibrated FLOOR ("lowest honest rating"); the LLM may RAISE
    # a specific confirmed instance but must not drop a known finding below it. Without this
    # floor the reporting model drifted identical findings apart and under-rated clear
    # criticals (e.g. mass assignment to an admin role rated 'high').
    _cat_floor = None
    try:
        _ft, _entry = _cat.lookup(title, pairs[0][1] if pairs else None)
        if _entry and _entry.get("severity") in _SEV:
            _cat_floor = _entry["severity"]
    except Exception:
        _cat_floor = None

    def _clamp_floor(sev: str) -> str:
        if _cat_floor and _SEV.index(sev) < _SEV.index(_cat_floor):
            return _cat_floor
        return sev

    def _apply_bounds(sev: str) -> tuple[str, str]:
        """Raise to the catalog floor, then CAP at the proof ceiling (the cap wins —
        an unconfirmed instance of a normally-high class is still unconfirmed).
        Returns (severity, note)."""
        if sev not in _SEV:
            sev = "info"
        raised = _clamp_floor(sev)
        if _SEV.index(raised) > _SEV.index(_ceiling):
            return _ceiling, (f"capped at '{_ceiling}' — {_proof_class} ({_proof_reason})")
        if raised != sev:
            return raised, f"raised to catalog floor '{_cat_floor}'"
        return raised, ""
    # Attach richer NVD context (description + references) when this is a CVE finding and the
    # network is allowed (same gate as the LLM; lookup_cve is cached + offline-safe).
    cve_ctx: dict = {}
    if allow_llm:
        cve_ctx = _cve_context(base.get("cve_id") or _find_cve(title, pairs))
        if cve_ctx:
            base["cve_id"] = cve_ctx["cve_id"]
            base["references"] = cve_ctx.get("references") or base.get("references") or []
            if cve_ctx.get("cve_description") and len(base.get("description", "")) < 40:
                base["description"] = cve_ctx["cve_description"]
            # Deterministic CVSS: attach the vector + the score computed from it (not the
            # feed's or the model's), so the report shows a re-derivable number.
            if cve_ctx.get("cvss_vector"):
                from . import cvss as _cvss
                _sc = _cvss.base_score(cve_ctx["cvss_vector"])
                if _sc is not None:
                    base["cvss_vector"] = cve_ctx["cvss_vector"]
                    base["cvss_score"] = _sc
    if allow_llm:
        refined = _llm_refine(base, title, severity, status, description, target_url,
                              pairs, cal_sev, gateway=gateway, profile_id=profile_id,
                              cve=cve_ctx, proof_class=_proof_class, proof_reason=_proof_reason,
                              ceiling=_ceiling)
        if refined is not None:
            # preserve CVE refs/id + proof fields the LLM step does not carry in its schema
            refined[0].setdefault("cve_id", base.get("cve_id", ""))
            refined[0].setdefault("references", base.get("references", []))
            refined[0]["proof_class"] = _proof_class
            refined[0]["proof_basis"] = _proof_reason
            refined[0]["confidence"] = base["confidence"]
            r_enr, r_sev, r_rat = refined
            bounded, note = _apply_bounds(r_sev)
            if note:
                r_rat = f"{r_rat} ({note})" if r_rat else note
            r_enr["severity_rationale"] = r_rat
            return r_enr, bounded, r_rat
    bounded, note = _apply_bounds(cal_sev)
    if note:
        rationale = f"{rationale} ({note})" if rationale else note
        base["severity_rationale"] = rationale
    return base, bounded, rationale


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def calibrate_run(db, run_id: str, *, gateway=None, llm_max: int | None = None) -> dict:
    """Enrich EVERY finding of a run (clear title/description/reproduce) and recalibrate
    severity, persisting `enrichment` + the corrected `severity`. Deterministic for all
    findings (fast, offline-safe); the LLM refines up to `llm_max` findings (highest severity
    first). `llm_max=None` reads `VAPT_ENRICH_LLM_MAX` (default 500 — i.e. every finding gets
    an LLM-written title/description when a gateway is reachable, per operator choice).
    Returns counts."""
    import os as _os
    from sqlalchemy import select
    from vapt_persistence.models import Finding, FindingObservation

    if llm_max is None:
        try:
            llm_max = int(_os.environ.get("VAPT_ENRICH_LLM_MAX", "500"))
        except ValueError:
            llm_max = 500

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
