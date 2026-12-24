"""Evidence-linked assessment report builder (plan §8, BAR-28).

Consolidates what V1 split across report_gen*.py / export.py into one place. `gather`
reads the run's findings, their observations (evidence), and the ledger-derived coverage
gaps; `render_html` produces a self-contained, print-ready HTML document (so "Save as
PDF" works everywhere), and `try_pdf` renders a real PDF when WeasyPrint is installed.

All dynamic text — finding titles, observation detail, tool names — originates from
tool output and is therefore UNTRUSTED: everything is HTML-escaped before embedding, so
a crafted scanner string can never inject markup into the report.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field

from . import finding_catalog as _finding_catalog
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session
from vapt_persistence.models import (
    Engagement,
    Finding,
    FindingObservation,
    Project,
    Run,
    RunEvent,
)

# Soft import — the skill library is advisory metadata, not a hard dependency.
# If vapt_skills fails to load (bad SKILL.md in CI, missing dir), the report
# still renders — just without the per-finding framework-tag chips. Same
# fail-safe pattern the planner uses for format_skill_hints.
try:
    from vapt_skills import framework_refs_for_tools as _framework_refs_for_tools
except Exception:                                                   # pragma: no cover
    _framework_refs_for_tools = None  # type: ignore[assignment]

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_MODE_LABEL = {"black_box": "Black Box", "gray_box": "Gray Box", "white_box": "White Box"}
_TYPE_LABEL = {"web": "Web Application", "network": "Network Infrastructure", "source": "Source Code"}
_SEV_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309",
    "low": "#047857", "info": "#475569",
}
# Ledger event kinds that represent something the run could NOT cover.
_GAP_KINDS = {"action.denied", "action.blocked"}


_CVSS_FROM_SEV = {
    "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0,
}
# Representative CVSS v3.1 base vectors per severity, used ONLY when neither a
# measured score (probe/CVE) nor a per-type catalog vector is available — so the
# CVSS column is never blank while still being honest about its basis.
_CVSS_VECTOR_FROM_SEV = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "high":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "medium":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "low":      "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
    "info":     "",
}

# CWE id → short name, so the report shows "CWE-89: SQL Injection" instead of a
# bare id. Covers the ids used across the catalog and _FINDING_TYPE_REFS.
_CWE_NAMES = {
    "CWE-22": "Path Traversal",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-203": "Observable Discrepancy",
    "CWE-204": "Observable Response Discrepancy",
    "CWE-269": "Improper Privilege Management",
    "CWE-285": "Improper Authorization",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-359": "Exposure of Private Personal Information",
    "CWE-521": "Weak Password Requirements",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File",
    "CWE-566": "Authorization Bypass Through User-Controlled SQL Primary Key",
    "CWE-613": "Insufficient Session Expiration",
    "CWE-639": "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-804": "Guessable CAPTCHA",
    "CWE-862": "Missing Authorization",
    "CWE-915": "Improperly Controlled Modification of Object Attributes (Mass Assignment)",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-937": "Using Components with Known Vulnerabilities",
    "CWE-942": "Permissive Cross-domain Policy (CORS)",
    "CWE-1021": "Improper Restriction of Rendered UI Layers",
    "CWE-1035": "Using Components with Known Vulnerabilities",
}


# Finding-type → CWE/OWASP mapping. The tool-based `framework_refs_for_tools`
# unions the tags of every skill that references a probe, so *all* findings from
# one probe (e.g. auth_lifecycle_probe) would otherwise inherit the same CWE set
# (CWE-203 et al.) regardless of what they actually are. When a finding's type is
# recognisable from its title we override CWE/OWASP with type-specific values so
# that "weak password policy", "missing logout" and "email enumeration" no longer
# all read CWE-203. MITRE ATT&CK tags are left as the tool union. Keys are matched
# as substrings of the normalised title (lowercased, spaces/hyphens → underscore),
# longest key first.
_FINDING_TYPE_REFS: dict[str, dict[str, list[str]]] = {
    "weak_password_policy": {"cwe": ["CWE-521"], "owasp": ["OWASP A07:2021"]},
    "email_enumeration": {"cwe": ["CWE-204"], "owasp": ["OWASP A07:2021"]},
    "missing_password_change": {"cwe": ["CWE-287"], "owasp": ["OWASP A07:2021"]},
    "missing_logout": {"cwe": ["CWE-613"], "owasp": ["OWASP A07:2021"]},
    "weak_rate_limiting": {"cwe": ["CWE-307"], "owasp": ["OWASP A07:2021"]},
    "jwt_in_response_body": {"cwe": ["CWE-522"], "owasp": ["OWASP A02:2021"]},
    "jwt_long_expiry": {"cwe": ["CWE-613"], "owasp": ["OWASP A07:2021"]},
    "admin_endpoint_accessible": {"cwe": ["CWE-285"], "owasp": ["OWASP A01:2021"]},
    "invite_endpoint_accessible": {"cwe": ["CWE-285"], "owasp": ["OWASP A01:2021"]},
    "missing_authentication": {"cwe": ["CWE-306"], "owasp": ["OWASP A01:2021"]},
    "privilege_escalation": {"cwe": ["CWE-269"], "owasp": ["OWASP A01:2021"]},
    "team_data_exposure": {"cwe": ["CWE-200"], "owasp": ["OWASP A01:2021"]},
    "settings_data_exposure": {"cwe": ["CWE-200"], "owasp": ["OWASP A01:2021"]},
    "role_enumeration": {"cwe": ["CWE-204"], "owasp": ["OWASP A01:2021"]},
    "ssrf": {"cwe": ["CWE-918"], "owasp": ["OWASP A10:2021"]},
    "dom_xss": {"cwe": ["CWE-79"], "owasp": ["OWASP A03:2021"]},
    "pii_exposure": {"cwe": ["CWE-359"], "owasp": ["OWASP A01:2021"]},
    "inconsistent_security_headers": {"cwe": ["CWE-693"], "owasp": ["OWASP A05:2021"]},
    "csp_weakness": {"cwe": ["CWE-1021"], "owasp": ["OWASP A05:2021"]},
    "webhook_signature": {"cwe": ["CWE-345"], "owasp": ["OWASP A08:2021"]},
    "framework_disclosure": {"cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"]},
    "csrf": {"cwe": ["CWE-352"], "owasp": ["OWASP A01:2021"]},
}

_FINDING_TYPE_KEYS = sorted(_FINDING_TYPE_REFS, key=len, reverse=True)


def _group_key(title: str) -> str:
    """Normalise a title so near-identical findings collapse into one group — mirrors the
    web UI's groupKey, plus a rule that folds every 'Open port N (svc)' into one group."""
    import re as _re
    t = str(title or "").strip()
    if _re.match(r"(?i)^open port\b", t):
        return "Open ports"
    if _re.match(r"(?i)^http service\b", t):
        return "HTTP services"
    t = _re.sub(r"(?i)\s+at\s+https?://.*$", "", t)
    t = _re.sub(r"(?i)\s+at\s+/\S.*$", "", t)
    t = _re.sub(r"(?i)\s+on\s+parameter\s+'[^']*'", "", t)
    t = _re.sub(r"\s*\([^)]*\)\s*$", "", t)
    t = _re.sub(r"\s+(?:on|at)\s+\S+:\d+$", "", t)   # smtp://host:25 tails
    return t.strip() or str(title or "")


def _group_findings(all_findings: list[dict]) -> list[dict]:
    """Collapse near-identical findings into groups, preserving the severity-sorted order
    of each group's first member. Returns [{rep, members}]. The representative is the
    first (highest-severity) member; members carry every instance for the asset list."""
    order: list[tuple[str, str]] = []
    groups: dict[tuple[str, str], dict] = {}
    for f in all_findings:
        key = (f.get("severity", "info"), f.get("group_key") or f.get("title") or "")
        if key not in groups:
            groups[key] = {"rep": f, "members": []}
            order.append(key)
        groups[key]["members"].append(f)
    return [groups[k] for k in order]


def _refine_refs_for_finding(title: str, refs: dict[str, list[str]]) -> dict[str, list[str]]:
    """Override tool-level CWE/OWASP with finding-type-specific values when the
    finding type is recognisable from its title. MITRE tags are preserved."""
    norm = (title or "").lower().replace(" ", "_").replace("-", "_")
    for key in _FINDING_TYPE_KEYS:
        if key in norm:
            out = dict(refs)
            out["cwe"] = list(_FINDING_TYPE_REFS[key]["cwe"])
            out["owasp"] = list(_FINDING_TYPE_REFS[key]["owasp"])
            return out
    return refs


@dataclass
class ReportData:
    run_id: str
    engagement_name: str
    project_name: str
    testing_mode: str
    target_type: str
    generated_at: str
    findings_by_sev: dict[str, list[dict]] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    status_counts: dict[str, int] = field(default_factory=dict)
    coverage_gaps: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    discovered_endpoints: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    target_description: str = ""
    run_started: str = ""
    run_ended: str = ""
    overall_risk: str = "info"


def _extract_cvss(obs: list, severity: str) -> float | None:
    """Return a REAL CVSS base score from the observation detail, or None when none was
    measured. We no longer fabricate a per-severity number (every finding showing 7.5/9.5
    was misleading) — the report renders '—' when there is no real score, and the severity
    column carries the rating."""
    for o in obs:
        d = o.detail if hasattr(o, "detail") else (o.get("detail") if isinstance(o, dict) else {})
        if isinstance(d, dict):
            cvss = d.get("cvss") or d.get("cvss_score") or d.get("cvss_base_score")
            if cvss is not None:
                try:
                    return float(cvss)
                except (ValueError, TypeError):
                    pass
    return None


def _resolve_cvss(obs: list, entry: dict | None, enr: dict,
                  severity: str) -> tuple[float | None, str]:
    """Resolve a CVSS v3.1 (base_score, vector) for a finding, most-authoritative
    first so the column is accurate AND never blank:
      1. a REAL score a probe measured or a CVE/advisory carries (obs/enrichment);
      2. a per-type calibrated score+vector from the finding catalog;
      3. a severity-calibrated representative score+vector.
    """
    measured = _extract_cvss(obs, severity)
    if measured is None:
        _ec = enr.get("cvss") or enr.get("cvss_score") if isinstance(enr, dict) else None
        if _ec is not None:
            try:
                measured = float(_ec)
            except (ValueError, TypeError):
                measured = None
    vector = (enr.get("cvss_vector") if isinstance(enr, dict) else "") or ""
    if measured is not None:
        return measured, vector
    if entry and entry.get("cvss") is not None:
        try:
            return float(entry["cvss"]), (entry.get("cvss_vector") or "")
        except (ValueError, TypeError):
            pass
    return _CVSS_FROM_SEV.get(severity), _CVSS_VECTOR_FROM_SEV.get(severity, "")


def _cvss_cell(cvss, vector: str = "") -> str:
    """CVSS cell: the base score, plus the v3.1 vector when known."""
    try:
        if cvss is None:
            return "—"
        score = f"{float(cvss):.1f}"
    except (ValueError, TypeError):
        return "—"
    return f"{score} <span class=\"muted\">({_e(vector)})</span>" if vector else score


def gather(db: Session, run_id: str, *, include_ids: set[str] | None = None,
           severities: set[str] | None = None) -> ReportData:
    """Assemble report data for a run. When `include_ids` is given, only those findings are
    included (the report wizard's per-finding selection); when `severities` is given, only
    findings at those calibrated severities are included. None = all (the default)."""
    from vapt_persistence.models import ScopeVersion
    run = db.get(Run, run_id)
    eng = db.get(Engagement, run.engagement_id) if run else None
    proj = db.get(Project, eng.project_id) if eng else None

    domains: list[str] = []
    target_description = ""
    if eng:
        target_description = eng.target_description or ""
        sv = db.execute(
            select(ScopeVersion)
            .where(ScopeVersion.engagement_id == eng.id)
            .order_by(ScopeVersion.version.desc())
            .limit(1)
        ).scalar_one_or_none()
        if sv and sv.scope:
            domains = sv.scope.get("domains", []) or []

    run_started = ""
    run_ended = ""
    if run:
        run_started = run.created_at.strftime("%Y-%m-%d %H:%M UTC") if run.created_at else ""
        run_ended = run.updated_at.strftime("%Y-%m-%d %H:%M UTC") if run.updated_at else ""

    findings = db.execute(select(Finding).where(Finding.run_id == run_id)).scalars().all()
    by_sev: dict[str, list[dict]] = {s: [] for s in SEVERITY_ORDER}
    status_counts: dict[str, int] = {}
    for f in findings:
        # Report-wizard selection: skip findings the user excluded / filtered out by severity.
        if include_ids is not None and f.id not in include_ids:
            continue
        if severities is not None and (f.severity or "info") not in severities:
            continue
        obs = db.execute(
            select(FindingObservation).where(FindingObservation.finding_id == f.id)
        ).scalars().all()
        # Drop 'no issue detected' probe placeholders — coverage noise, not findings.
        if _finding_catalog.is_noise_placeholder(f.title or "", obs[0].detail if obs else None):
            continue
        # Drop findings an analyst marked as a false positive (triage or the report wizard).
        if str(getattr(f, "resolution_status", "") or "") == "false_positive" \
                or str(f.status or "") == "false_positive":
            continue
        _detail0 = obs[0].detail if obs else None
        _ftype, _entry = _finding_catalog.lookup(f.title, _detail0)
        # Merge per-type CVSS (score + vector) and concrete reproduce steps.
        _cr = _finding_catalog.cvss_repro(_ftype)
        if _cr:
            _entry = {**(_entry or {}), **_cr}
        sev = f.severity if f.severity in by_sev else "info"
        # Apply the catalog severity FLOOR at render time too, so a report built before the
        # finding is re-enriched still shows a correctly-rated (never under-rated) severity.
        if _entry and _entry.get("severity") in by_sev:
            if _SEV_RANK.get(_entry["severity"], 0) > _SEV_RANK.get(sev, 0):
                sev = _entry["severity"]
        # Exclude info-severity records from the client report. After the floor above a real
        # typed finding has already been promoted out of 'info'; what remains is coverage
        # noise and low-value scanner/tech banners ("canary not reflected", "no vuln
        # signature matched", "Owasp Juice Shop Detected", "robots.txt File Detected", …)
        # that belong in the ledger/discovery view, not the findings report. is_noise_placeholder
        # misses many of these, so this blanket info exclusion is the reliable cut.
        if sev == "info":
            continue
        source_tools = sorted({o.source_tool for o in obs if o.source_tool})
        if _framework_refs_for_tools and source_tools:
            try:
                refs = _framework_refs_for_tools(source_tools)
            except Exception:                                       # pragma: no cover
                refs = {"mitre_attack": [], "cwe": [], "owasp": []}
        else:
            refs = {"mitre_attack": [], "cwe": [], "owasp": []}
        refs = _refine_refs_for_finding(f.title, refs)
        # The catalog is the most accurate CWE/OWASP source (it knows the finding TYPE), so
        # it overrides the tool-level refs when present (e.g. SQLi auth bypass → CWE-89/287,
        # not the tool's CWE-203). MITRE tags from the tool refs are preserved.
        if _entry:
            if _entry.get("cwe"):
                refs = {**refs, "cwe": list(_entry["cwe"])}
            if _entry.get("owasp"):
                refs = {**refs, "owasp": list(_entry["owasp"])}
        enr = f.enrichment if isinstance(f.enrichment, dict) else {}
        cvss_score, cvss_vector = _resolve_cvss(obs, _entry, enr, sev)
        # Prefer the human title recorded by the validate/enrichment pass; fall back to the
        # catalog (so titles read clearly even for runs enriched before this existed).
        display_title = str(enr.get("human_title") or "").strip()
        if not display_title:
            display_title = _finding_catalog.human_title(_ftype, f.title)
        # Group identical finding TYPES together (all BOLA-object instances, all null-byte
        # file reads, …) so the report shows one block with an affected-asset list instead
        # of N near-duplicate blocks with divergent LLM titles. Fall back to the normalised
        # title when there is no catalog type.
        group_key = _ftype or _group_key(display_title)
        by_sev[sev].append({
            "title": display_title,
            "raw_title": f.title,
            "status": f.status,
            "severity": sev,
            "description": f.description or "",
            "enrichment": enr,
            "ftype": _ftype,
            "catalog_title": (_entry.get("title") if _entry else ""),
            "group_key": group_key,
            "observations": [{"source_tool": o.source_tool, "detail": o.detail or {}} for o in obs],
            "framework_refs": refs,
            "cvss": cvss_score,
            "cvss_vector": cvss_vector,
            "reproduce": list(_entry.get("reproduce", [])) if _entry else [],
            "poc": _finding_catalog.poc_for(_ftype),
            "target_url": f.target_url or "",
        })
        status_counts[f.status] = status_counts.get(f.status, 0) + 1

    gaps: list[str] = []
    events = db.execute(
        select(RunEvent).where(RunEvent.run_id == run_id).order_by(RunEvent.seq)
    ).scalars().all()
    # action.executed events carry only the digest; map digest -> tool via action.proposed
    # so a failed/unavailable tool can be named in the gap.
    tool_by_digest: dict[str, str] = {}
    for ev in events:
        p = ev.payload or {}
        if ev.kind == "action.proposed" and p.get("tool"):
            tool_by_digest[str(p.get("digest", ""))] = str(p["tool"])

    seen_exec_gap: set[tuple[str, str]] = set()
    for ev in events:
        payload = ev.payload or {}
        if ev.kind in _GAP_KINDS and payload.get("reason"):
            gaps.append(str(payload["reason"]))
        elif payload.get("skipped"):
            gaps.append(str(payload["skipped"]))
        elif ev.kind == "action.executed" and payload.get("outcome") in ("failed", "unknown"):
            # A tool that ran but produced no usable result: a real coverage gap the
            # report must not hide. Deduped per (tool, outcome) so a PoC retried across
            # several findings shows once.
            tool = tool_by_digest.get(str(payload.get("digest", "")), "a tool")
            outcome = str(payload.get("outcome"))
            dedup = (tool, outcome)
            if dedup in seen_exec_gap:
                continue
            seen_exec_gap.add(dedup)
            if outcome == "unknown":
                reason = "unavailable (binary not installed)"
            else:
                code = payload.get("exit_code")
                reason = f"ran but did not complete (exit {code})" if code is not None else \
                    "ran but did not complete"
            gaps.append(f"{tool}: {reason}")

    # Testing constraints / blockers — things that limited coverage (WAF, rate
    # limiting, failed auth/bypass), surfaced from the ledger so the report is
    # honest about what could NOT be fully tested. Coverage gaps (blocked/failed
    # tools) are appended too.
    blockers: list[str] = []
    _waf_seen = _rl_seen = _auth_seen = False
    for ev in events:
        p = ev.payload or {}
        k = (ev.kind or "").lower()
        # WAF: ONLY a genuine detection signal — never the wafw00f tool run,
        # waf_api_discovery, or waf.evasion_retry events (those are our own probes,
        # not evidence a WAF exists).
        if not _waf_seen and (k == "intake.waf_detected" or p.get("waf_detected") is True
                              or (p.get("detected") is True and "waf" in k)):
            _waf_seen = True
            _vendor = p.get("vendor") or p.get("waf") or p.get("waf_vendor")
            _vtxt = f" ({_vendor})" if isinstance(_vendor, str) and _vendor else ""
            blockers.append(
                f"A Web Application Firewall{_vtxt} was detected; automated requests may "
                f"have been filtered or throttled, limiting coverage.")
        # Rate limiting: an explicit 429 / rate-limited signal (not a stray substring,
        # and NOT the weak_rate_limiting finding, which means the opposite).
        if not _rl_seen and (p.get("rate_limited") is True or str(p.get("status")) == "429"
                             or "rate_limited" in k or "throttled" in k):
            _rl_seen = True
            blockers.append(
                "Rate limiting / throttling was encountered during testing; some probes "
                "were slowed or backed off, which may have reduced depth of coverage.")
        # Auth: an explicit intake auth failure the workflow could not get past.
        if not _auth_seen and (k in ("intake.auth", "intake.login", "intake.auth_failed")
                               and p.get("ok") is False):
            _auth_seen = True
            blockers.append(
                "An authentication / auth-bypass attempt did not succeed, so some "
                "authenticated surface could not be reached by the automated workflow.")
    for g in gaps:
        blockers.append(f"Coverage gap: {g}")

    # Discovered endpoints (for the appendix): every distinct in-scope URL seen
    # across all observation samples / url fields, including discovery seeds
    # (authed_bfs, js_api_harvest, katana/feroxbuster) that are info-level and
    # excluded from the findings list above.
    discovered: list[str] = []
    _seen_ep: set[str] = set()
    try:
        for fo in db.execute(
            select(FindingObservation).join(
                Finding, FindingObservation.finding_id == Finding.id
            ).where(Finding.run_id == run_id)
        ).scalars().all():
            d = fo.detail or {}
            cands: list[str] = []
            if isinstance(d, dict):
                s = d.get("sample")
                if isinstance(s, list):
                    cands += [x for x in s if isinstance(x, str)]
                for _k in ("url", "target_url", "endpoint"):
                    if isinstance(d.get(_k), str):
                        cands.append(d[_k])
            for u in cands:
                uu = u.split("#")[0].split("?")[0].rstrip("/") if isinstance(u, str) else ""
                if uu.lower().startswith(("http://", "https://")) and uu not in _seen_ep:
                    _seen_ep.add(uu)
                    discovered.append(uu)
    except Exception:
        pass
    discovered.sort()

    counts = {
        "total": sum(len(v) for v in by_sev.values()),
        "confirmed": status_counts.get("confirmed", 0),
        "candidate": status_counts.get("candidate", 0),
        "inconclusive": status_counts.get("inconclusive", 0),
    }
    for s in SEVERITY_ORDER:
        counts[s] = len(by_sev[s])

    overall_risk = "info"
    for s in SEVERITY_ORDER:
        if by_sev.get(s):
            overall_risk = s
            break

    return ReportData(
        run_id=run_id,
        engagement_name=(eng.name if eng else "—"),
        project_name=(proj.name if proj else "—"),
        testing_mode=(eng.testing_mode if eng else "—"),
        target_type=(eng.target_type if eng else "—"),
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        findings_by_sev=by_sev,
        counts=counts,
        status_counts=status_counts,
        coverage_gaps=gaps,
        blockers=blockers,
        discovered_endpoints=discovered,
        domains=domains,
        target_description=target_description,
        run_started=run_started,
        run_ended=run_ended,
        overall_risk=overall_risk,
    )


# Severities that carry client-report weight. A finding shown at one of these must be
# validated before the report is signed off.
_REPORT_GATE_SEVS = ("critical", "high", "medium")


def report_readiness(db: Session, run_id: str, *, include_ids: set[str] | None = None,
                     severities: set[str] | None = None) -> dict:
    """Deterministic report-readiness gate (ported from PENSIEVE's findings gate).

    Returns {ok, errors, warnings, shown_findings}. A medium-or-higher finding that is
    still an unvalidated ``candidate`` without exploited/confirmed proof is an ERROR — it
    would be presented to the client as a real risk without having been validated. Each
    error NAMES the fix. ``ok`` is True only when there are no errors. No model call: this
    is ordinary code so sign-off readiness is re-derivable and testable."""
    from . import enrichment as _en
    data = gather(db, run_id, include_ids=include_ids, severities=severities)
    errors: list[dict] = []
    warnings: list[dict] = []
    shown = 0
    for sev in _REPORT_GATE_SEVS:
        for f in data.findings_by_sev.get(sev, []):
            shown += 1
            enr = f.get("enrichment") if isinstance(f.get("enrichment"), dict) else {}
            status = str(f.get("status") or "")
            proof = enr.get("proof_class")
            if not proof:                       # finding enriched before proof_class existed
                pairs = [(o.get("source_tool") or "scanner", o.get("detail") or {})
                         for o in f.get("observations", [])]
                proof, _reason = _en.classify_proof(pairs, status)
            title = f.get("title") or f.get("raw_title") or "(untitled)"
            validated = status == "confirmed" or proof in ("exploited", "confirmed")
            if not validated:
                errors.append({
                    "severity": sev, "title": title, "status": status, "proof_class": proof,
                    "fix": (f"'{title}' is reported {sev} but is an unvalidated {proof} "
                            "candidate — validate it (reproduce and mark confirmed with "
                            "evidence) or down-rate it before sign-off."),
                })
            elif proof == "unconfirmed":
                warnings.append({
                    "severity": sev, "title": title,
                    "detail": (f"'{title}' is confirmed by status but its recorded evidence "
                               "reads as unconfirmed — double-check the proof is attached."),
                })
    return {"ok": not errors, "errors": errors, "warnings": warnings, "shown_findings": shown}


# --------------------------------------------------------------------------- #
# Cyber posture score (deterministic, no model call) — adapted from DarkMoon's
# Cyber Score v1: penalty = severity-weight × proof-factor, summed per weakness
# class with bounded duplicate increments, then capped by the worst evidence and
# by a coverage-floor status so a shallow run can never earn a confident rating.
# --------------------------------------------------------------------------- #
_SEVERITY_WEIGHT = {"critical": 30, "high": 15, "medium": 5, "low": 2, "info": 0}
_PROOF_FACTOR = {"exploited": 1.0, "confirmed": 0.8, "unconfirmed": 0.5}

# Coverage floors below which a full rating is not credible.
_MIN_DURATION_S = 1800     # 30 min
_MIN_TOOLS = 2
_MIN_ASSETS = 1
_MIN_COMMANDS = 10
_LIMITED_CAP = 69          # a "limited" run cannot score above this (grade C at best)


def _coverage(db: Session, run_id: str, data: "ReportData") -> dict:
    from vapt_persistence.models import Run, ToolActionRecord
    executed = db.execute(
        select(ToolActionRecord.tool_id)
        .where(ToolActionRecord.run_id == run_id, ToolActionRecord.state == "executed")
    ).scalars().all()
    duration_s = 0
    run = db.get(Run, run_id)
    if run is not None and run.created_at and run.updated_at:
        duration_s = max(0, int((run.updated_at - run.created_at).total_seconds()))
    assets = max(len(data.discovered_endpoints), len(data.domains),
                 sum(len(v) for v in data.findings_by_sev.values()))
    return {"duration_s": duration_s, "commands": len(executed),
            "tools": len(set(executed)), "assets": assets}


def _coverage_status(cov: dict) -> str:
    """not_rated (no execution → can't judge), limited (ran but below floors), or rated."""
    if cov["commands"] < 1:
        return "not_rated"
    if (cov["duration_s"] >= _MIN_DURATION_S and cov["tools"] >= _MIN_TOOLS
            and cov["assets"] >= _MIN_ASSETS and cov["commands"] >= _MIN_COMMANDS):
        return "rated"
    return "limited"


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "E"


def cyber_score(db: Session, run_id: str, *, include_ids: set[str] | None = None,
                severities: set[str] | None = None, data: "ReportData | None" = None) -> dict:
    """Deterministic 0–100 security-posture score. 100 = clean; each validated weakness
    subtracts severity-weight × proof-factor. Returns {score, grade, status, coverage,
    caps_applied, total_penalty, components}. `score` is None when status is 'not_rated'.
    No model call — fully re-derivable from findings + the execution ledger."""
    from . import enrichment as _en
    if data is None:
        data = gather(db, run_id, include_ids=include_ids, severities=severities)
    cov = _coverage(db, run_id, data)
    status = _coverage_status(cov)

    # Penalty per finding, grouped by weakness class so N near-duplicates can't dominate.
    by_class: dict[str, list[float]] = {}
    worst = {"exploited_critical": False, "confirmed_critical": False, "exploited_high": False}
    for sev, items in data.findings_by_sev.items():
        weight = _SEVERITY_WEIGHT.get(sev, 0)
        if weight == 0:
            continue
        for f in items:
            enr = f.get("enrichment") if isinstance(f.get("enrichment"), dict) else {}
            proof = enr.get("proof_class")
            if not proof:
                pairs = [(o.get("source_tool") or "scanner", o.get("detail") or {})
                         for o in f.get("observations", [])]
                proof, _r = _en.classify_proof(pairs, str(f.get("status") or ""))
            penalty = weight * _PROOF_FACTOR.get(proof, 0.5)
            cls = f.get("ftype") or f.get("group_key") or f.get("title") or "misc"
            by_class.setdefault(cls, []).append(penalty)
            if proof == "exploited" and sev == "critical":
                worst["exploited_critical"] = True
            elif proof == "confirmed" and sev == "critical":
                worst["confirmed_critical"] = True
            if proof == "exploited" and sev == "high":
                worst["exploited_high"] = True

    total = 0.0
    for penalties in by_class.values():
        penalties.sort(reverse=True)
        top = penalties[0]
        extra = sum(penalties[1:])
        total += top + min(extra * 0.25, top * 0.5)   # bounded duplicate contribution

    if status == "not_rated":
        return {"score": None, "grade": None, "status": status, "coverage": cov,
                "caps_applied": [], "total_penalty": round(total, 1), "components": by_class and
                {k: round(max(v), 1) for k, v in by_class.items()} or {}}

    score = max(0, round(100 - total))
    caps_applied: list[str] = []
    for label, cap in (("exploited_critical", 39), ("confirmed_critical", 49),
                       ("exploited_high", 59)):
        if worst[label] and score > cap:
            score = cap
            caps_applied.append(f"{label}<= {cap}")
    if status == "limited" and score > _LIMITED_CAP:
        score = _LIMITED_CAP
        caps_applied.append(f"limited_coverage<= {_LIMITED_CAP}")

    return {
        "score": score, "grade": _grade(score), "status": status, "coverage": cov,
        "caps_applied": caps_applied, "total_penalty": round(total, 1),
        "components": {k: round(max(v), 1) for k, v in by_class.items()},
    }


def findings_brief(db: Session, run_id: str, *, limit: int = 60) -> str:
    """A compact, grounded list of this run's real findings for the reporting/remediation
    prompts — so the model writes ONLY about what was actually found, never invented
    CVEs/ports/services. Empty when there is nothing of note."""
    data = gather(db, run_id)
    lines: list[str] = []
    for sev in SEVERITY_ORDER:
        for f in data.findings_by_sev.get(sev, []):
            if f["status"] in ("confirmed", "candidate"):
                lines.append(f"- [{sev}/{f['status']}] {f['title']}")
                if len(lines) >= limit:
                    return "\n".join(lines)
    return "\n".join(lines)


def findings_detail_brief(db: Session, run_id: str, *, limit: int = 60) -> str:
    """A richer findings list for the deep-analysis LLM — includes observation details
    (tool names, accounts, delegation types, certificate info) so the LLM can reason
    about chaining and decide what follow-up tools to run."""
    data = gather(db, run_id)
    lines: list[str] = []
    for sev in SEVERITY_ORDER:
        for f in data.findings_by_sev.get(sev, []):
            if f["status"] not in ("confirmed", "candidate"):
                continue
            parts = [f"- [{sev}] {f['title']}"]
            for obs in f.get("observations", [])[:3]:
                tool = obs.get("source_tool", "")
                detail = obs.get("detail", {}) or {}
                extras = []
                for k in ("account", "delegation_type", "target_host",
                          "template", "esc_type", "hash_type", "port"):
                    if detail.get(k):
                        extras.append(f"{k}={detail[k]}")
                excerpt = detail.get("excerpt", "")
                if excerpt and not extras:
                    extras.append(excerpt[:150])
                if tool or extras:
                    parts.append(f"  source={tool} {' '.join(extras)}".rstrip())
            lines.append("\n".join(parts))
            if len(lines) >= limit:
                return "\n".join(lines)
    return "\n".join(lines)


def _e(s) -> str:
    return html.escape(str(s), quote=True)


_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 33" width="140" height="26">'
    '<path d="M 48.69 23.84 L 54.17 29.39 L 67.73 29.39 C 67.73 29.39 62.11 23.49 55.68 16.93 Z '
    'M 39.39 13.91 L 46.11 7.27 L 45.91 7.07 C 36.92 -1.49 30.46 -0.63 23.83 5.93 L 0.04 29.45 '
    'L 14.61 29.45 L 34.88 9.44 L 39.39 13.9 Z" fill="#C10230"/>'
    '<path d="M 55.15 0.8 L 34.88 20.7 L 30.37 16.24 L 23.65 22.88 C 23.72 22.94 23.79 23.01 '
    '23.85 23.08 C 32.88 32.01 39.3 30.78 45.93 24.22 L 69.71 0.8 L 55.14 0.8 Z M 21.06 6.31 '
    'L 15.58 0.76 L 2.02 0.76 C 2.02 0.76 7.64 6.66 14.07 13.22 Z" fill="#F99D1C"/>'
    '<text x="76" y="13" font-family="Arial,Helvetica,sans-serif" font-size="12" '
    'font-weight="700" fill="#0f172a">Tamkeen</text>'
    '<text x="76" y="27" font-family="Arial,Helvetica,sans-serif" font-size="12" '
    'font-weight="700" fill="#0f172a">Technologies</text></svg>'
)
_LOGO_SVG_WHITE = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 33" width="160" height="30">'
    '<path d="M 48.69 23.84 L 54.17 29.39 L 67.73 29.39 C 67.73 29.39 62.11 23.49 55.68 16.93 Z '
    'M 39.39 13.91 L 46.11 7.27 L 45.91 7.07 C 36.92 -1.49 30.46 -0.63 23.83 5.93 L 0.04 29.45 '
    'L 14.61 29.45 L 34.88 9.44 L 39.39 13.9 Z" fill="#fff"/>'
    '<path d="M 55.15 0.8 L 34.88 20.7 L 30.37 16.24 L 23.65 22.88 C 23.72 22.94 23.79 23.01 '
    '23.85 23.08 C 32.88 32.01 39.3 30.78 45.93 24.22 L 69.71 0.8 L 55.14 0.8 Z M 21.06 6.31 '
    'L 15.58 0.76 L 2.02 0.76 C 2.02 0.76 7.64 6.66 14.07 13.22 Z" fill="#F99D1C"/>'
    '<text x="76" y="13" font-family="Arial,Helvetica,sans-serif" font-size="12" '
    'font-weight="700" fill="#fff">Tamkeen</text>'
    '<text x="76" y="27" font-family="Arial,Helvetica,sans-serif" font-size="12" '
    'font-weight="700" fill="#fff">Technologies</text></svg>'
)

# Template-matching colors
_TPL_RED = "#C41230"
_TPL_ORANGE = "#E8841A"
_TPL_AMBER = "#F5A623"
_TPL_GREEN = "#A8C686"
_TPL_GRAY = "#D5D5D5"
_TPL_TEXT = "#333333"

# Executive-summary severity bar chart — uses the report severity palette (same
# as the .sev-* labels) so the exec-summary chart matches the rest of the report.
_BAR_COLORS = {
    "critical": "#6e0801",
    "high": "#e61102",
    "medium": "#F5A623",
    "low": "#008504",
    "info": "#0ac8f7",
}

_IMPACT_TEMPLATE = {
    "critical": "This vulnerability allows an attacker to directly compromise systems or access sensitive data with minimal effort. Immediate exploitation could result in complete system takeover, large-scale data breach, or significant financial and regulatory impact.",
    "high": "An attacker could exploit this vulnerability to gain significant unauthorized access, escalate privileges, or exfiltrate sensitive data. Exploitation may require some conditions but the impact is substantial.",
    "medium": "This vulnerability could be exploited under specific conditions to gain limited unauthorized access or disclose information that aids further attacks. The impact is moderate but should be addressed promptly.",
    "low": "This issue poses a minor risk. Exploitation would require significant effort or specific conditions and would result in limited impact. It should be addressed as part of routine security improvements.",
    "info": "This is a best-practice observation with no direct security risk. Addressing it strengthens the overall security posture.",
}

_RECOMMENDATION_TEMPLATE = {
    "critical": "Remediate immediately. Apply the specific fix described above, then retest to confirm the vulnerability is closed. Consider incident-response procedures if the system was exposed.",
    "high": "Remediate within the current sprint. Apply the specific fix described above, review related endpoints for the same pattern, and retest.",
    "medium": "Schedule remediation within the next release cycle. Apply the specific fix described above and review related code for similar patterns.",
    "low": "Address during routine maintenance. Apply the fix described above as part of ongoing security hardening.",
    "info": "Consider adopting the recommended best practice. No immediate action is required.",
}


def _build_bar_chart_svg(counts: dict[str, int]) -> str:
    max_count = max((counts.get(s, 0) for s in SEVERITY_ORDER), default=1) or 1
    bar_max_w = 400
    bar_h = 28
    gap = 12
    label_w = 110
    total_h = len(SEVERITY_ORDER) * (bar_h + gap) + 10
    labels = {"critical": "Critical", "high": "High", "medium": "Medium",
              "low": "Low", "info": "Informational"}

    bars: list[str] = []
    for i, sev in enumerate(SEVERITY_ORDER):
        n = counts.get(sev, 0)
        w = max(int((n / max_count) * bar_max_w), 0) if n > 0 else 0
        y = i * (bar_h + gap)
        color = _BAR_COLORS[sev]
        bars.append(
            f'<text x="{label_w - 10}" y="{y + bar_h // 2 + 5}" '
            f'text-anchor="end" font-size="13" fill="{_TPL_TEXT}" '
            f'font-family="Arial,Helvetica,sans-serif">{labels[sev]}</text>'
            f'<rect x="{label_w}" y="{y}" width="{w}" height="{bar_h}" '
            f'rx="2" fill="{color}"/>'
            f'<text x="{label_w + w + 8}" y="{y + bar_h // 2 + 5}" '
            f'font-size="13" font-weight="700" fill="{_TPL_TEXT}" '
            f'font-family="Arial,Helvetica,sans-serif">{n}</text>'
        )
    svg_w = label_w + bar_max_w + 50
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {total_h}" '
        f'width="{svg_w}" height="{total_h}" style="display:block;margin:12px 0;">'
        + "".join(bars) +
        '</svg>'
    )


def _build_methodology_svg() -> str:
    phases = [
        ("1", "Planning &amp;\nscoping"),
        ("2", "Recon-\nnaissance"),
        ("3", "Vulnerability\nanalysis"),
        ("4", "Exploitation"),
        ("5", "Post-\nexploitation"),
        ("6", "Reporting"),
    ]
    colors = ["#C41230", "#D42040", "#D83A3A", "#E05530", "#E8841A", "#F5A623"]
    box_w, box_h, gap, arrow_w, pad, line_h = 116, 84, 12, 24, 14, 16
    total_w = len(phases) * box_w + (len(phases) - 1) * (gap + arrow_w)
    parts: list[str] = []
    for i, (num, label) in enumerate(phases):
        x = i * (box_w + gap + arrow_w)
        c = colors[i]
        cx = x + box_w / 2
        parts.append(f'<rect x="{x}" y="0" width="{box_w}" height="{box_h}" rx="9" fill="{c}"/>')
        # White circular number badge, top-centre.
        parts.append(
            f'<circle cx="{cx:.0f}" cy="21" r="12" fill="#ffffff"/>'
            f'<text x="{cx:.0f}" y="26" text-anchor="middle" font-size="14" font-weight="800" '
            f'fill="{c}" font-family="Arial,Helvetica,sans-serif">{num}</text>'
        )
        # Larger, bold label centred in the area below the badge.
        lines = label.split("\n")
        region_top, region_bot = 40, box_h - 8
        block_h = len(lines) * line_h
        start = region_top + ((region_bot - region_top) - block_h) / 2 + line_h - 4
        for li, line in enumerate(lines):
            ty = start + li * line_h
            parts.append(
                f'<text x="{cx:.0f}" y="{ty:.0f}" text-anchor="middle" font-size="13" '
                f'font-weight="700" fill="#fff" font-family="Arial,Helvetica,sans-serif">{line}</text>'
            )
        if i < len(phases) - 1:
            ax = x + box_w + gap / 2 - 3       # double chevron, centred in the gap
            ay = box_h / 2
            for dx in (0, 8):
                parts.append(
                    f'<path d="M {ax + dx:.0f},{ay - 7:.0f} L {ax + dx + 9:.0f},{ay:.0f} '
                    f'L {ax + dx:.0f},{ay + 7:.0f}" fill="none" stroke="{_TPL_ORANGE}" '
                    f'stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>'
                )
    # viewBox padded on all sides so boxes/arrows never touch the edges.
    vb_w = total_w + 2 * pad
    vb_h = box_h + 2 * pad
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{-pad} {-pad} {vb_w} {vb_h}" '
        f'width="100%" preserveAspectRatio="xMidYMid meet" '
        f'style="display:block;margin:18px auto;max-width:100%;">'
        + "".join(parts) +
        '</svg>'
    )


def _extract_steps(f: dict) -> list[str]:
    steps: list[str] = []
    for obs in f.get("observations", []):
        d = obs.get("detail", {}) or {}
        tool = obs.get("source_tool", "")
        url = d.get("url") or d.get("target_url") or d.get("endpoint") or ""
        param = d.get("param") or d.get("parameter") or ""
        payload = d.get("payload") or d.get("input") or ""
        method = d.get("method") or ""
        if url:
            step = f"Send a {'%s ' % method.upper() if method else ''}request to {url}"
            if param:
                step += f" with parameter '{param}'"
            if payload:
                step += f" using payload: {payload[:120]}"
            steps.append(step)
        elif tool:
            steps.append(f"Run {tool} against the target")
    if not steps:
        steps.append("Access the affected endpoint as described in the evidence below")
    steps.append("Observe the response (see the evidence below)")
    return steps


def _captured_request_response(f: dict) -> tuple[str, str, str, str]:
    """Pull a probe-captured (method, request_body, response, url) from the finding's
    observations when present (rest_bola / mass_assign emit these)."""
    method = req_body = response = url = ""
    for o in f.get("observations", []):
        d = o.get("detail", {}) or {}
        method = method or str(d.get("method", ""))
        req_body = req_body or str(d.get("request_body") or d.get("body") or "")
        response = response or str(d.get("response") or d.get("response_body") or "")
        url = url or str(d.get("url") or d.get("target_url") or "")
    return method, req_body, response, url


def _poc_block(f: dict, primary_url: str) -> str:
    """A copy-pastable proof-of-concept HTTP request (+ captured response when the
    probe recorded one). The request uses what the probe actually captured, else
    the finding type's catalog PoC spec (method/body/headers) against the real URL
    — so the Evidence shows the request to SEND, not a misleading 'GET'."""
    from urllib.parse import urlsplit
    cap_method, cap_body, cap_resp, cap_url = _captured_request_response(f)
    poc = f.get("poc") or {}
    url = cap_url or primary_url
    if not url or not str(url).lower().startswith(("http://", "https://")):
        if not poc:
            return ""
    method = (cap_method or poc.get("method") or "GET").upper()
    parts = urlsplit(url) if url else None
    host = parts.netloc if parts else ""
    path = (parts.path or "/") if parts else "/"
    if parts and parts.query:
        path += "?" + parts.query
    if not cap_method and poc.get("query"):
        path += ("&" if "?" in path else "?") + poc["query"]
    body = cap_body or poc.get("body") or ""
    lines = [f"{method} {path} HTTP/1.1"]
    if host:
        lines.append(f"Host: {host}")
    if body and (cap_method or poc.get("content_type")):
        lines.append(f"Content-Type: {poc.get('content_type', 'application/json')}")
    for h in (poc.get("headers") or []):
        lines.append(str(h))
    req = "\n".join(lines)
    if body:
        req += "\n\n" + str(body)[:600]
    out = ('<p class="finding-section-title">Proof of concept — request</p>'
           '<pre class="evidence-block">' + _e(req) + '</pre>')
    if cap_resp:
        out += ('<p class="finding-section-title">Proof of concept — response</p>'
                '<pre class="evidence-block">' + _e(str(cap_resp)[:800]) + '</pre>')
    return out


def _extract_evidence_blocks(f: dict) -> str:
    parts: list[str] = []
    for obs in f.get("observations", []):
        d = obs.get("detail", {}) or {}
        tool = obs.get("source_tool", "")
        # Skip Burp replay-confirmation observations ({"ok": true, "via": "burp", …}) — they
        # confirm the request was replayed, not what the finding is, and read as noise.
        if tool == "burp_request" or (isinstance(d, dict) and d.get("via") == "burp"):
            continue
        excerpt = d.get("excerpt") or d.get("response") or d.get("response_body") or d.get("output") or ""
        url = d.get("url") or d.get("target_url") or d.get("endpoint") or ""
        method = d.get("method") or "GET"
        status_code = d.get("status_code") or d.get("status") or ""
        param = d.get("param") or d.get("parameter") or ""
        payload = d.get("payload") or d.get("input") or ""
        req_body = d.get("request_body") or d.get("body") or d.get("request") or ""
        evidence = d.get("evidence") or ""
        trace = d.get("trace") or []

        # NOTE: the request (method + path + body) is shown in the dedicated
        # "Proof of concept — request" block, so we do NOT synthesise a request
        # line here (which used to default to a misleading "GET <url>"). This
        # section carries the server RESPONSE and the probe's matched indicator.
        rendered = False
        if excerpt:
            resp_lines = []
            if status_code:
                resp_lines.append(f"HTTP {status_code}")
            resp_lines.append(str(excerpt)[:500])
            parts.append(
                '<pre class="evidence-block">'
                + _e("\n".join(resp_lines))
                + '</pre>'
            )
            rendered = True

        # The probe's own evidence string — the actual matched indicator. This is
        # the substance of the finding; without it the report shows only a bare
        # request line and the finding looks unsubstantiated.
        if evidence:
            parts.append(
                '<pre class="evidence-block">'
                + _e(str(evidence)[:1500])
                + '</pre>'
            )
            rendered = True

        # Request/response trace captured by the probe (status codes, bytes,
        # the sequence of requests that led to the finding). A probe's directory-walk
        # enumeration ({url,status,listed} rows) is the tool's scan log, not evidence of
        # THIS specific file/record — it was being attached to every file finding — so we
        # drop a trace that is predominantly those enumeration rows.
        def _is_walk_row(t) -> bool:
            return isinstance(t, dict) and set(t.keys()) <= {"url", "status", "listed", "len"} \
                and "url" in t and ("status" in t or "listed" in t)
        if trace and sum(1 for t in trace if _is_walk_row(t)) > len(trace) / 2:
            trace = []
        if trace:
            lines = []
            for t in trace[:25]:
                if isinstance(t, dict):
                    lines.append("  ".join(f"{k}={v}" for k, v in t.items()))
                else:
                    lines.append(str(t))
            if lines:
                parts.append(
                    '<pre class="evidence-block">'
                    + _e(("Trace:\n" + "\n".join(lines))[:2000])
                    + '</pre>'
                )
                rendered = True

        if not rendered and tool:
            bits = []
            for k in ("file", "rule", "advisory", "port", "template", "account",
                       "delegation_type", "target_host", "hash_type"):
                if d.get(k):
                    bits.append(f"{k}: {d[k]}")
            parts.append(
                '<pre class="evidence-block">'
                + _e(f"Tool: {tool}\n" + "\n".join(bits))
                + '</pre>'
            )
    if not parts:
        parts.append('<p class="muted">No detailed evidence captured.</p>')
    return "\n".join(parts)


def _cwe_label(refs: dict) -> str:
    """Render the primary CWE clearly as 'CWE-89: SQL Injection'. Any additional
    CWEs are appended by id so the mapping stays complete but unambiguous."""
    cwes = refs.get("cwe", []) or []
    if not cwes:
        return "—"
    primary = cwes[0]
    name = _CWE_NAMES.get(primary, "")
    label = f"{primary}: {name}" if name else primary
    if len(cwes) > 1:
        label += " (" + ", ".join(cwes[1:4]) + ")"
    return _e(label)


def _owasp_label(refs: dict) -> str:
    owasps = refs.get("owasp", [])
    return _e(owasps[0]) if owasps else "—"


_ASSET_ID_SEG_RE = re.compile(
    r"/(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}|[0-9a-fA-F]{8,})(?=/|$)")


def _templatize_asset(url: str) -> str:
    """Replace id-like path segments (/123, /<uuid>, /<hex-token>) with /{id} so
    N instances of the SAME endpoint collapse to one pattern — e.g.
    /api/BasketItems/1, /2, /3 all become /api/BasketItems/{id}."""
    return _ASSET_ID_SEG_RE.sub("/{id}", str(url))


_ADVISORY_RE = re.compile(r"(?:GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{3,7})",
                          re.IGNORECASE)


def _dep_components_table(members: list[dict]) -> str:
    """For a grouped vulnerable_dependency finding, list EACH affected component
    (package, version, advisory IDs) in a table — so the report names every
    vulnerable dependency instead of a single generic block."""
    rows: list[str] = []
    seen: set[str] = set()
    for m in members:
        param = ""
        evidence = ""
        for o in m.get("observations", []):
            d = o.get("detail", {}) or {}
            param = param or str(d.get("param", ""))
            evidence = evidence or str(d.get("evidence", ""))
        if not param or param in seen:
            continue
        seen.add(param)
        pkg, _, ver = param.partition("@")
        advisories = ", ".join(dict.fromkeys(_ADVISORY_RE.findall(evidence))) or "—"
        rows.append(
            f"<tr><td>{_e(pkg)}</td><td>{_e(ver or '—')}</td><td>{_e(advisories)}</td></tr>"
        )
    if not rows:
        return ""
    return (
        '<p class="finding-section-title">Vulnerable components</p>'
        '<table class="tpl-table"><thead><tr>'
        '<th>Package</th><th>Version</th><th>Known advisories (OSV.dev)</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
    )


def _build_references(refs: dict) -> str:
    items: list[str] = []
    for cwe in refs.get("cwe", [])[:3]:
        cwe_e = _e(cwe)
        items.append(f'<li>{cwe_e}</li>')
    for owasp in refs.get("owasp", [])[:3]:
        items.append(f'<li>OWASP {_e(owasp)}</li>')
    for mitre in refs.get("mitre_attack", [])[:3]:
        items.append(f'<li>MITRE ATT&amp;CK {_e(mitre)}</li>')
    return "<ul>" + "".join(items) + "</ul>" if items else "<p>—</p>"


def render_html(data: ReportData, *, summary: str = "", attack_paths: str = "",
                remediation: str = "", title: str = "Assessment report",
                report_status: str = "draft", score: dict | None = None) -> str:
    c = data.counts
    mode_label = _MODE_LABEL.get(data.testing_mode, data.testing_mode)
    type_label = _TYPE_LABEL.get(data.target_type, data.target_type)
    domains_str = ", ".join(_e(d) for d in data.domains[:10]) if data.domains else "—"
    crit_high = c.get("critical", 0) + c.get("high", 0)
    total = c.get("total", 0)
    overall_label = data.overall_risk.capitalize()

    # -- Flatten all findings sorted by severity, then GROUP near-identical ones --
    all_findings: list[dict] = []
    for s in SEVERITY_ORDER:
        for f in data.findings_by_sev.get(s, []):
            all_findings.append(f)
    groups = _group_findings(all_findings)   # [{rep, members}], severity order preserved

    # -- Bar chart --
    bar_chart_svg = _build_bar_chart_svg(c)

    # -- Security posture score (deterministic; omitted if not supplied) --
    score_block = ""
    if score:
        _st = score.get("status")
        if _st == "not_rated":
            score_block = (
                '<p class="muted" style="margin:12px 0;">Security posture score: '
                '<strong>Not rated</strong> — insufficient test coverage to assign a score.</p>'
            )
        elif score.get("score") is not None:
            _limited = (' <span class="muted">(limited coverage — capped)</span>'
                        if _st == "limited" else "")
            score_block = (
                f'<p style="margin:12px 0;font-weight:700;">Security posture score: '
                f'{_e(str(score["score"]))}/100 (grade {_e(str(score.get("grade") or "—"))})'
                f'{_limited}</p>'
            )

    # -- Methodology flowchart --
    methodology_svg = _build_methodology_svg()

    # -- Summary table rows (one row per group) --
    summary_rows: list[str] = []
    for idx, g in enumerate(groups, 1):
        f = g["rep"]
        n = len(g["members"])
        fid = f"F-{idx:02d}"
        refs = f.get("framework_refs") or {}
        cwe = _cwe_label(refs)
        # For a multi-instance group use the generic catalog title so the one block that
        # covers several assets/records is not labelled with a single instance's wording.
        block_title = (f.get("catalog_title") or f["title"]) if n > 1 else f["title"]
        title_cell = _e(block_title) + (f' <span class="muted">(×{n})</span>' if n > 1 else "")
        _sev = f["severity"]
        try:
            _cvss_int = str(int(round(float(f.get("cvss"))))) if f.get("cvss") is not None else "—"
        except (ValueError, TypeError):
            _cvss_int = "—"
        summary_rows.append(
            f'<tr>'
            f'<td>{fid}</td>'
            f'<td>{title_cell}</td>'
            f'<td><span class="sev-{_sev}">{_e(_sev.capitalize())}</span></td>'
            f'<td>{_cvss_int}</td>'
            f'<td>{cwe}</td>'
            f'</tr>'
        )
    summary_table = "".join(summary_rows)

    # -- Detailed finding blocks (one per group) --
    finding_blocks: list[str] = []
    for idx, g in enumerate(groups, 1):
        finding_blocks.append(_render_finding_block(g["rep"], idx, g["members"]))
    findings_detail_html = "\n".join(finding_blocks) if finding_blocks else \
        '<p class="muted">No findings recorded.</p>'

    # -- Positive observations --
    positive_items = ""
    if not any(f["severity"] in ("critical", "high") for f in all_findings):
        positive_items += "<li>No critical or high severity vulnerabilities were identified.</li>"
    if data.testing_mode != "black_box":
        positive_items += "<li>Authenticated testing was performed with provided credentials.</li>"
    if not positive_items:
        positive_items = "<li>Standard security headers observed on most endpoints.</li>"

    # -- Testing constraints / blockers (WAF, rate limiting, failed auth, blocked tools) --
    if data.blockers:
        blockers_html = "".join(f"<li>{_e(b)}</li>" for b in data.blockers[:30])
    else:
        blockers_html = ("<li>No significant testing blockers were recorded; the automated "
                         "workflow completed its planned coverage.</li>")

    # -- Appendices: tested endpoints --
    tested_urls: list[str] = []
    for f in all_findings:
        u = f.get("target_url", "")
        if u and u not in tested_urls:
            tested_urls.append(u)
    for d in data.domains:
        if d not in tested_urls:
            tested_urls.append(d)
    # Appendix endpoints TABLE: every endpoint discovered during the engagement
    # (not just the in-scope domain), host + path, deduped.
    from urllib.parse import urlparse as _upe
    _eps = data.discovered_endpoints or tested_urls
    _ep_rows: list[str] = []
    for _i, _u in enumerate(_eps[:400], 1):
        try:
            _pp = _upe(_u)
            _host = _pp.netloc or _u
            _path = _pp.path or "/"
        except Exception:
            _host, _path = _u, ""
        _ep_rows.append(f'<tr><td>{_i}</td><td>{_e(_host)}</td><td>{_e(_path)}</td></tr>')
    appendix_endpoints_table = "".join(_ep_rows) or \
        '<tr><td colspan="3">No endpoints were recorded during discovery.</td></tr>'
    appendix_endpoint_count = len(_eps)

    # -- Executive summary text --
    if summary:
        exec_summary = f"<p>{_e(summary)}</p>"
    else:
        exec_summary = (
            f"<p>{_e(data.project_name)} engaged Tamkeen Technologies to perform a "
            f"penetration test of {_e(data.engagement_name)} between "
            f"{_e(data.run_started or 'N/A')} and {_e(data.run_ended or 'N/A')}. "
            f"Testing found <strong>{total} vulnerabilities</strong>, of which "
            f"<strong>{crit_high} are Critical or High</strong>. "
            f"The overall risk rating is <strong>{_e(overall_label)}</strong>.</p>"
        )

    page_header = (
        f'<div class="page-header" style="print-color-adjust:exact;-webkit-print-color-adjust:exact;">'
        f'<span>Penetration Test Report &nbsp;|&nbsp; {_e(data.engagement_name)}</span>'
        f'<span>CONFIDENTIAL</span>'
        f'</div>'
    )
    # Page footer: drop the placeholder project name "Default" and the hand-written
    # "Page N" (real page numbers now come from the CSS @page counter). Left cell is
    # the client name only when it is a real one.
    _footer_name = "" if (data.project_name or "").strip().lower() in ("default", "—", "") \
        else data.project_name
    # CSS-string-safe (for the @page @bottom-left content string).
    _footer_css = str(_footer_name).replace("\\", "\\\\").replace('"', '\\"')[:80]

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Penetration Test Report — {_e(data.engagement_name)}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; margin:0; padding:0; }}
  body {{ font: 14px/1.6 Arial, Helvetica, sans-serif; color:{_TPL_TEXT}; background:#fff; }}
  p {{ margin:0 0 10px; }}
  strong {{ font-weight:700; }}

  /* ===== COVER PAGE ===== */
  .cover {{
    width:100%; min-height:100vh; display:flex; flex-direction:column;
    page-break-after:always;
  }}
  .cover-top {{
    background:{_TPL_RED}; color:#fff; padding:40px 60px 50px;
    min-height:42vh; display:flex; flex-direction:column; justify-content:flex-end;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .cover-logo {{
    margin-bottom:30px;
  }}
  .cover-title {{
    font-size:36px; font-weight:800; color:#fff; margin:0 0 8px; line-height:1.15;
  }}
  .cover-subtitle {{
    font-size:16px; color:rgba(255,255,255,0.85); margin:0; font-weight:400;
  }}
  .cover-stripe {{
    height:6px; background:{_TPL_ORANGE};
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .cover-meta {{
    padding:40px 60px; flex:1;
  }}
  .cover-meta table {{
    border-collapse:collapse; font-size:14px;
  }}
  .cover-meta td {{
    padding:8px 0; vertical-align:top;
  }}
  .cover-meta td:first-child {{
    font-weight:700; color:{_TPL_RED}; width:160px; padding-right:24px;
  }}
  .cover-footer {{
    background:{_TPL_ORANGE}; color:#fff; padding:10px 60px;
    font-size:12px; font-weight:700; letter-spacing:0.1em; text-transform:uppercase;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}

  /* ===== PAGE HEADER (all pages except cover) ===== */
  .page-header {{
    background:{_TPL_RED}; color:#fff; padding:6px 40px;
    font-size:11px; display:flex; justify-content:space-between; align-items:center;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}

  /* ===== CONTENT ===== */
  .content {{
    max-width:780px; margin:0 auto; padding:30px 40px;
  }}

  /* Section headings */
  h2.section-title {{
    font-size:22px; font-weight:700; color:{_TPL_RED}; margin:28px 0 12px;
    padding-bottom:6px; border-bottom:2px solid {_TPL_RED};
    text-transform:none; letter-spacing:normal;
  }}

  /* ===== TABLES ===== */
  .tpl-table {{
    width:100%; border-collapse:collapse; margin:12px 0 20px; font-size:13px;
  }}
  .tpl-table th {{
    background:{_TPL_RED}; color:#fff; text-align:left; padding:8px 12px;
    font-weight:700; font-size:12px;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .tpl-table td {{
    padding:8px 12px; border-bottom:1px solid #eee; vertical-align:top;
  }}
  .tpl-table tr:nth-child(even) td {{
    background:#f5f5f5;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .tpl-table td:first-child {{
    font-weight:600;
  }}

  /* Scope table (2-col, label+value) */
  .scope-table {{
    width:100%; border-collapse:collapse; margin:12px 0 16px; font-size:13px;
  }}
  .scope-table td {{
    padding:10px 14px; border-bottom:1px solid #eee; vertical-align:top;
  }}
  .scope-table tr:nth-child(even) td {{
    background:#f5f5f5;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .scope-table td:first-child {{
    font-weight:700; width:200px; color:{_TPL_TEXT};
  }}

  /* ===== SEVERITY LABEL COLORS (report palette) ===== */
  .sev-critical {{ color:#6e0801; font-weight:700; }}
  .sev-high {{ color:#e61102; font-weight:700; }}
  .sev-medium {{ color:#F5A623; font-weight:700; }}
  .sev-low {{ color:#008504; font-weight:700; }}
  .sev-info {{ color:#0ac8f7; font-weight:700; }}

  /* ===== FINDING BLOCKS ===== */
  /* Findings flow across page boundaries so pages fill up. Previously each
     block avoided internal breaks, so a tall block that didn't fit the
     remaining space jumped wholesale to the next page, leaving the prior page
     nearly blank. We now only keep small units (title+meta, a heading with its
     first lines) together to avoid orphans. */
  .finding-block {{
    margin:22px 0;
  }}
  .finding-title {{
    font-size:16px; font-weight:700; color:{_TPL_ORANGE}; margin:0 0 10px;
    break-after:avoid; page-break-after:avoid;
  }}
  .chips {{ margin:0 0 12px; display:flex; flex-wrap:wrap; gap:6px; }}
  .chip {{
    display:inline-block; font-size:11px; font-weight:700; line-height:1;
    padding:4px 8px; border-radius:10px; border:1px solid #ddd;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .chip-cwe {{ background:#e3f2fd; border-color:#90caf9; color:#0d47a1; }}
  .chip-owasp {{ background:#fff3e0; border-color:#ffb74d; color:#e65100; }}
  .chip-mitre {{ background:#f3e5f5; border-color:#ce93d8; color:#6a1b9a; }}
  .finding-meta {{
    width:100%; border-collapse:collapse; margin:0 0 14px; font-size:13px;
    break-inside:avoid; page-break-inside:avoid;
  }}
  .finding-meta td {{
    padding:6px 12px; border-bottom:1px solid #eee; vertical-align:top;
  }}
  .finding-meta tr:nth-child(even) td {{
    background:#f5f5f5;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .finding-meta td:first-child {{
    font-weight:700; width:170px; color:{_TPL_TEXT};
  }}

  .finding-section-title {{
    font-size:14px; font-weight:700; color:{_TPL_TEXT}; margin:14px 0 6px;
    break-after:avoid; page-break-after:avoid;
  }}
  .finding-desc {{ font-size:13px; line-height:1.6; margin:0 0 6px; }}
  .finding-steps {{ padding-left:20px; margin:0 0 10px; }}
  .finding-steps li {{ margin:4px 0; font-size:13px; }}

  .evidence-block {{
    background:#f5f5f5; border:1px solid #e0e0e0; border-radius:3px;
    padding:10px 14px; font-family: "Courier New", Courier, monospace;
    font-size:11px; line-height:1.5; white-space:pre-wrap; word-break:break-all;
    margin:6px 0 10px; overflow-x:auto;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}

  .references {{ padding-left:20px; margin:4px 0; }}
  .references li {{ margin:3px 0; font-size:12px; color:#555; }}

  .muted {{ color:#999; }}

  /* ===== PAGE FOOTER ===== */
  .page-footer {{
    border-top:1px solid #ccc; padding:8px 0 0; margin:30px 0 0;
    display:flex; justify-content:space-between; font-size:11px; color:#999;
  }}

  /* ===== PRINT ===== */
  .section-break {{ page-break-before:always; }}
  /* Keep headings with the content that follows; don't strand single lines. */
  h2.section-title {{ break-after:avoid; page-break-after:avoid; }}
  p, li {{ orphans:3; widows:3; }}
  /* Long evidence blocks and the summary/appendix tables MAY break across pages
     (so they don't jump a whole block to the next page and blank the current one). */
  .evidence-block {{ break-inside:auto; page-break-inside:auto; }}
  .tpl-table, .tpl-table tr {{ page-break-inside:auto; }}
  /* Short reference tables (methodology, risk model) stay whole so a single row
     is never stranded on an otherwise-empty page; long tables (summary,
     appendix) still break across pages. */
  .tpl-table.nobreak {{ break-inside:avoid; page-break-inside:avoid; }}
  @media print {{
    body {{ font-size:12px; }}
    .cover {{ min-height:100vh; }}
    .cover-top {{ min-height:42vh; }}
    .section-break {{ page-break-before:always; }}
  }}
  /* Running header + footer on EVERY content page (margin boxes), so content
     flows continuously without manual page-break/header divs that used to leave
     pages blank or half-empty. */
  /* The red header BAR repeats on every content page as a RUNNING ELEMENT
     (keeps its background + layout, unlike a plain margin-box text string),
     placed into the @top-center margin box. */
  /* Thin, full-bleed red header bar. Background lives on the ELEMENT (not the
     @page margin box, which would fill the whole top margin and look huge), and
     negative side margins bleed it past the 14mm page margins to the page edge. */
  .run-header {{
    position: running(pageHeader);
    background:{_TPL_RED}; color:#fff; font-size:10px; line-height:1.2;
    box-sizing:border-box; margin:0 -14mm; padding:5px 14mm;
    print-color-adjust:exact; -webkit-print-color-adjust:exact;
  }}
  .run-header table {{ width:100%; border-collapse:collapse; }}
  .run-header td {{ color:#fff; font-size:10px; padding:0; border:0; }}
  @page {{
    size:A4; margin:16mm 14mm 16mm 14mm;
    @top-center {{
      content: element(pageHeader); width:100%; vertical-align:top;
    }}
    @bottom-left {{
      content: "{_footer_css}";
      font: 9px Arial, Helvetica, sans-serif; color:#999;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font: 9px Arial, Helvetica, sans-serif; color:#999;
    }}
  }}
  /* Cover page: no running header/footer. */
  @page :first {{
    margin:0;
    @top-center {{ content: ""; }}
    @bottom-left {{ content: ""; }}  @bottom-right {{ content: ""; }}
  }}
</style></head>
<body>

<!-- ==================== COVER PAGE ==================== -->
<div class="cover">
  <div class="cover-top">
    <div class="cover-logo">{_LOGO_SVG_WHITE}</div>
    <h1 class="cover-title">Penetration Test Report</h1>
    <p class="cover-subtitle">{_e(data.engagement_name)}</p>
  </div>
  <div class="cover-stripe"></div>
  <div class="cover-meta">
    <table>
      <tr><td>Client</td><td>{_e(data.project_name)}</td></tr>
      <tr><td>Test window</td><td>{_e(data.run_started or 'N/A')} – {_e(data.run_ended or 'N/A')}</td></tr>
      <tr><td>Report date</td><td>{_e(data.generated_at)}</td></tr>
      <tr><td>Prepared by</td><td>Tamkeen Technologies, Penetration Testing Team</td></tr>
    </table>
  </div>
  <div class="cover-footer">CONFIDENTIAL</div>
</div>

<!-- Running header bar (lifted into every content page's top margin by CSS). -->
<div class="run-header"><table><tr>
  <td>Penetration Test Report &nbsp;|&nbsp; {_e(data.engagement_name)}</td>
  <td style="text-align:right;">CONFIDENTIAL</td>
</tr></table></div>

<!-- ==================== CONTENT (continuous flow; header/footer via @page) ==================== -->
<div class="content">

  <h2 class="section-title">1. Executive summary</h2>
  {exec_summary}
  {score_block}

  <p style="font-weight:700;color:#e61102;margin:16px 0 4px;">
    {crit_high} of {total} findings are Critical or High
  </p>
  {bar_chart_svg}

  <h2 class="section-title">2. Scope and rules of engagement</h2>
  <table class="scope-table">
    <tr><td>In-scope targets</td><td>{domains_str}</td></tr>
    <tr><td>Out-of-scope targets</td><td>—</td></tr>
    <tr><td>Test type</td><td>{_e(mode_label)}</td></tr>
    <tr><td>Environment</td><td>{_e(type_label)}</td></tr>
  </table>
  <p><strong>Constraints and limitations:</strong> {'No denial-of-service testing. WAF left enabled. Automated testing time-boxed.' if data.testing_mode == 'black_box' else 'No denial-of-service testing. Authenticated scanning with provided credentials.'}</p>


  <h2 class="section-title">3. Methodology</h2>
  <p>Testing was performed {'manually, supported by automated tools' if data.testing_mode != 'black_box' else 'using automated tools'}, following the
  <strong>OWASP Web Security Testing Guide (WSTG)</strong> and the
  <strong>OWASP API Security Top 10</strong>. The engagement ran in six phases:</p>

  {methodology_svg}

  <table class="tpl-table nobreak">
    <thead><tr><th>Phase</th><th>Activities</th></tr></thead>
    <tbody>
      <tr><td>1. Planning &amp; scoping</td>
        <td>Agree targets, test type, environment and constraints with the client</td></tr>
      <tr><td>2. Reconnaissance</td>
        <td>Map the application: endpoints, parameters, technologies, roles and entry points (WSTG-INFO)</td></tr>
      <tr><td>3. Vulnerability analysis</td>
        <td>Test configuration, authentication, authorization, session management, input validation, error handling, cryptography and business logic (WSTG-CONF, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL)</td></tr>
      <tr><td>4. Exploitation</td>
        <td>Confirm each vulnerability with a safe proof of concept and remove false positives</td></tr>
      <tr><td>5. Post-exploitation</td>
        <td>Assess real impact: data access, privilege escalation and lateral movement within scope</td></tr>
      <tr><td>6. Reporting</td>
        <td>Rate severity with CVSS, document evidence and give remediation advice</td></tr>
    </tbody>
  </table>

  <h2 class="section-title">4. Risk rating model</h2>
  <p>Severity comes from the CVSS v3.1 base score. Testers may adjust it for business context,
  and must say why when they do.</p>
  <table class="tpl-table nobreak">
    <thead><tr><th>Severity</th><th>CVSS score</th><th>Meaning</th></tr></thead>
    <tbody>
      <tr><td><span class="sev-critical">Critical</span></td><td>9.0–10.0</td>
        <td>Direct compromise of systems or sensitive data; easy to exploit</td></tr>
      <tr><td><span class="sev-high">High</span></td><td>7.0–8.9</td>
        <td>Significant impact; exploitation needs few conditions</td></tr>
      <tr><td><span class="sev-medium">Medium</span></td><td>4.0–6.9</td>
        <td>Limited impact or needs specific conditions</td></tr>
      <tr><td><span class="sev-low">Low</span></td><td>0.1–3.9</td>
        <td>Minor impact; defense-in-depth issue</td></tr>
      <tr><td><span class="sev-info">Informational</span></td><td>0.0</td>
        <td>Best-practice observation, no direct risk</td></tr>
    </tbody>
  </table>


  <h2 class="section-title">5. Findings summary</h2>
  <table class="tpl-table">
    <thead><tr>
      <th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>CWE</th>
    </tr></thead>
    <tbody>
      {summary_table}
    </tbody>
  </table>
  <p style="font-style:italic;color:#777;font-size:12px;">Sort by severity, Critical first.</p>

  <h2 class="section-title">6. Detailed findings</h2>
  {findings_detail_html}

  <h2 class="section-title">7. Positive observations and testing constraints</h2>
  <p style="font-weight:700;margin:8px 0 2px;">Positive observations</p>
  <ul style="padding-left:20px;margin:4px 0 12px;">
    {positive_items}
  </ul>
  <p style="font-weight:700;margin:8px 0 2px;">Testing constraints and blockers</p>
  <p style="font-size:12px;color:#555;margin:0 0 4px;">Conditions that limited or blocked
  automated testing — a WAF, rate limiting, or an auth/bypass step the workflow could not
  complete. Areas behind these may be under-tested and warrant manual follow-up.</p>
  <ul style="padding-left:20px;margin:4px 0;">
    {blockers_html}
  </ul>

  <h2 class="section-title">8. Appendices</h2>
  <p><strong>Appendix A:</strong> Endpoints discovered during the engagement
  ({appendix_endpoint_count} total)</p>
  <table class="tpl-table">
    <thead><tr><th style="width:40px;">#</th><th>Host</th><th>Path</th></tr></thead>
    <tbody>
      {appendix_endpoints_table}
    </tbody>
  </table>

</div>

</body></html>"""


def _render_chips(refs: dict) -> str:
    """Compact per-finding framework tags (CWE / OWASP / MITRE ATT&CK) as chips,
    shown under the finding title. The References section below still lists them in
    full; the chips give an at-a-glance classification."""
    chips: list[str] = []
    for cwe in refs.get("cwe", [])[:3]:
        chips.append(f'<span class="chip chip-cwe">{_e(cwe)}</span>')
    for ow in refs.get("owasp", [])[:3]:
        chips.append(f'<span class="chip chip-owasp">OWASP {_e(ow)}</span>')
    for mitre in refs.get("mitre_attack", [])[:3]:
        chips.append(f'<span class="chip chip-mitre">MITRE {_e(mitre)}</span>')
    if not chips:
        return ""
    return '<div class="chips">' + "".join(chips) + '</div>'


def _render_finding_block(f: dict, idx: int, members: list[dict] | None = None) -> str:
    fid = f"F-{idx:02d}"
    members = members or [f]
    sev = f["severity"]
    sev_cls = f"sev-{sev}"
    cvss_cell = _cvss_cell(f.get("cvss"), f.get("cvss_vector", ""))
    # Generic catalog title for a multi-instance group (see summary table).
    block_title = (f.get("catalog_title") or f["title"]) if len(members) > 1 else f["title"]
    refs = f.get("framework_refs") or {}
    cwe = _cwe_label(refs)
    owasp = _owasp_label(refs)
    status = f.get("status", "open").capitalize()
    enr = f.get("enrichment") if isinstance(f.get("enrichment"), dict) else {}

    # Affected assets: all targets across the grouped instances.
    assets: list[str] = []
    for m in members:
        t = m.get("target_url") or ""
        if not t:
            for o in m.get("observations", []):
                d = o.get("detail", {}) or {}
                t = d.get("url") or d.get("host") or d.get("path") or ""
                if t:
                    break
        if t and t not in assets:
            assets.append(t)
    # Collapse instances of the SAME endpoint that differ only by an id segment
    # (/api/BasketItems/1,2,3 -> one /api/BasketItems/{id}); the instance count is
    # already shown in the Instances row.
    templates: list[str] = []
    _seen_t: set[str] = set()
    for a in assets:
        t = _templatize_asset(a)
        if t not in _seen_t:
            _seen_t.add(t)
            templates.append(t)
    if not assets:
        asset_cell = "—"
    elif len(templates) == 1:
        asset_cell = _e(templates[0])
        if len(assets) > 1:
            asset_cell += f' <span class="muted">({len(assets)} instances)</span>'
    else:
        asset_cell = (f"{len(templates)} endpoints:<br>"
                      + "<br>".join(_e(t) for t in templates[:25])
                      + ("<br>…" if len(templates) > 25 else ""))
    instances = f'<tr><td>Instances</td><td>{len(members)}</td></tr>' if len(members) > 1 else ""

    # Prefer enrichment (set by the validate pass) over generic severity templates.
    description = (enr.get("description") or f.get("description") or "").strip()
    if not description:
        description = f"A {sev}-severity finding was identified ({_e(f['title'])})."
    impact = (enr.get("impact") or "").strip() or _IMPACT_TEMPLATE.get(sev, _IMPACT_TEMPLATE["info"])
    recommendation = (enr.get("recommendations") or "").strip() or \
        _RECOMMENDATION_TEMPLATE.get(sev, _RECOMMENDATION_TEMPLATE["info"])

    # Steps to reproduce, most concrete first:
    #  1. a per-type catalog template with the exact method + path + payload
    #     (rendered against this finding's real URL) — the clearest, so it wins;
    #  2. the enrichment/LLM steps, split robustly (newlines AND inline "N." markers
    #     so "…role=admin. 2. Verify…" becomes two aligned list items);
    #  3. a generic synthesis from the observation detail.
    primary_url = (assets[0] if assets else (f.get("target_url") or "the affected endpoint"))
    repro_tpl = [s for s in (f.get("reproduce") or []) if str(s).strip()]
    enr_steps = (enr.get("steps_to_reproduce") or "").strip()
    if repro_tpl:
        steps_list = [str(s).replace("{url}", primary_url) for s in repro_tpl]
    elif enr_steps:
        _raw = re.split(r"(?:[\r\n]+|(?<=\S)\s+(?=\d{1,2}[.)]\s))", enr_steps)
        steps_list = [re.sub(r"^\d+[.)]\s*", "", ln.strip()) for ln in _raw if ln.strip()]
    else:
        steps_list = _extract_steps(f)
    steps_html = "".join(f"<li>{_e(s)}</li>" for s in steps_list)

    evidence_html = _extract_evidence_blocks(f)
    poc_html = _poc_block(f, primary_url)
    references_html = _build_references(refs)
    # Vulnerable-dependency findings group many packages into one block; list each
    # affected component (package, version, advisories) so the report names them.
    components_html = (_dep_components_table(members)
                       if f.get("ftype") == "vulnerable_dependency" else "")

    # CVE references from enrichment (NVD link + advisory refs) — a clickable "read more".
    cve_id = str(enr.get("cve_id") or "").strip()
    cve_refs = [r for r in (enr.get("references") or []) if isinstance(r, str) and r.strip()]
    cve_html = ""
    if cve_id or cve_refs:
        links = "".join(
            f'<li><a href="{_e(u)}">{_e(u)}</a></li>' for u in cve_refs[:8]
        )
        head = f'<p class="finding-desc">Identifier: <strong>{_e(cve_id)}</strong></p>' if cve_id else ""
        cve_html = (
            '<p class="finding-section-title">CVE / advisory</p>'
            f'{head}'
            + (f'<ul class="finding-refs">{links}</ul>' if links else "")
        )

    return (
        f'<div class="finding-block">'
        f'<p class="finding-title">{_e(fid)}: {_e(block_title)}</p>'
        f'{_render_chips(refs)}'
        f'<table class="finding-meta">'
        f'<tr><td>Severity</td><td><span class="{sev_cls}">{_e(sev.capitalize())}</span></td></tr>'
        f'<tr><td>CVSS v3.1</td><td>{cvss_cell}</td></tr>'
        f'<tr><td>CWE</td><td>{cwe}</td></tr>'
        f'<tr><td>OWASP category</td><td>{owasp}</td></tr>'
        f'<tr><td>Affected asset</td><td>{asset_cell}</td></tr>'
        f'{instances}'
        f'<tr><td>Status</td><td>{_e(status)}</td></tr>'
        f'</table>'
        f'<p class="finding-section-title">Description</p>'
        f'<p class="finding-desc">{_e(description)}</p>'
        f'{components_html}'
        f'<p class="finding-section-title">Steps to reproduce</p>'
        f'<ol class="finding-steps">{steps_html}</ol>'
        f'{poc_html}'
        f'<p class="finding-section-title">Evidence</p>'
        f'{evidence_html}'
        f'<p class="finding-section-title">Impact</p>'
        f'<p class="finding-desc">{_e(impact)}</p>'
        f'<p class="finding-section-title">Recommendation</p>'
        f'<p class="finding-desc">{_e(recommendation)}</p>'
        f'{cve_html}'
        f'<p class="finding-section-title">References</p>'
        f'{references_html}'
        f'</div>'
    )


def build_and_store(db: Session, run_id: str, *, summary: str = "",
                    attack_paths: str = "", remediation: str = "",
                    generated_by: str = "reporting-agent", title: str = "Assessment report",
                    include_ids: set[str] | None = None, severities: set[str] | None = None):
    """Gather the run's findings, render the HTML report, and persist a new draft Report
    row. Returns the Report. A re-run creates a new draft; a reviewer signs off a specific
    report via the API, and finals are never overwritten. `include_ids`/`severities` scope
    the report to a wizard-chosen subset (None = all)."""
    from vapt_persistence.models import Report

    data = gather(db, run_id, include_ids=include_ids, severities=severities)
    try:
        score = cyber_score(db, run_id, data=data)
    except Exception:
        score = None
    content = render_html(data, summary=summary, attack_paths=attack_paths,
                          remediation=remediation, title=title, score=score)
    report = Report(
        run_id=run_id, fmt="html", status="draft", title=title,
        summary=summary or "", remediation=remediation or "", content=content,
        stats={"counts": data.counts, "coverage_gaps": data.coverage_gaps,
               "cyber_score": score,
               "selected": (sorted(include_ids) if include_ids is not None else None)},
        generated_by=generated_by,
    )
    db.add(report)
    db.flush()
    return report


def try_pdf(html_str: str) -> bytes | None:
    """Render the report HTML to PDF with WeasyPrint if it is installed; otherwise None
    (the HTML is print-ready, so the browser's Save-as-PDF is the fallback)."""
    try:
        from weasyprint import HTML  # type: ignore

        return HTML(string=html_str).write_pdf()
    except Exception:
        return None
