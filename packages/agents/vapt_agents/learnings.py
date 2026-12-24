"""Learnings loop (ported from PENSIEVE's pack.learn/promote).

A weakness class that is CONFIRMED across several independent runs is institutional
knowledge the methodology should capture. This module derives those recurring patterns as
candidate learnings and renders a ready-to-review SKILL stub — but it never edits the skill
library itself. Promotion is human-gated: an operator reviews a candidate and creates the
skill through the normal skills API. Deterministic and offline.
"""
from __future__ import annotations

from . import finding_catalog as _cat

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _covering_skill(ftype: str) -> str | None:
    """The id of an existing skill that already covers this finding type, if any."""
    try:
        from vapt_skills import SKILL_REGISTRY
    except Exception:                                    # pragma: no cover
        return None
    tok = ftype.replace("_", " ").lower()
    for s in SKILL_REGISTRY.all():
        hay = f"{s.id} {s.title} {s.when_to_use}".lower()
        if ftype.lower() in hay or tok in hay:
            return s.id
    return None


def derive_candidates(db, *, project_id: str | None = None, engagement_id: str | None = None,
                      min_confirmations: int = 2) -> list[dict]:
    """Finding types confirmed in >= `min_confirmations` DISTINCT runs. Scope to one
    engagement or project, or the whole instance. Returns candidate learnings, strongest
    (most confirmations, then highest severity) first."""
    from sqlalchemy import select
    from vapt_persistence.models import Engagement, Finding, FindingObservation, Run

    q = select(Finding).join(Run, Finding.run_id == Run.id).where(Finding.status == "confirmed")
    if engagement_id:
        q = q.where(Run.engagement_id == engagement_id)
    elif project_id:
        q = (q.join(Engagement, Run.engagement_id == Engagement.id)
             .where(Engagement.project_id == project_id))
    findings = db.execute(q).scalars().all()

    groups: dict[str, dict] = {}
    for f in findings:
        obs = db.execute(
            select(FindingObservation).where(FindingObservation.finding_id == f.id)
        ).scalars().first()
        detail = obs.detail if obs and isinstance(obs.detail, dict) else {}
        ftype = _cat.finding_type(f.title or "", detail)
        if not ftype:
            continue
        g = groups.setdefault(ftype, {"runs": set(), "finding_ids": [], "severities": []})
        g["runs"].add(f.run_id)
        g["finding_ids"].append(f.id)
        g["severities"].append(str(f.severity or "info"))

    candidates: list[dict] = []
    for ftype, g in groups.items():
        if len(g["runs"]) < min_confirmations:
            continue
        top_sev = max(g["severities"], key=lambda s: _SEV_RANK.get(s, 0))
        candidates.append({
            "finding_type": ftype,
            "title": _cat.human_title(ftype, ""),
            "confirmations": len(g["runs"]),          # distinct runs = independent confirmations
            "occurrences": len(g["finding_ids"]),
            "top_severity": top_sev,
            "example_finding_ids": g["finding_ids"][:3],
            "covered_by_skill": _covering_skill(ftype),
            "proposed_skill_id": f"learned-{ftype.replace('_', '-')}",
        })
    candidates.sort(key=lambda c: (c["confirmations"], _SEV_RANK.get(c["top_severity"], 0)),
                    reverse=True)
    return candidates


def skill_stub_for(candidate: dict) -> str:
    """Render a SKILL.md stub for a candidate — a human reviews and promotes it via the
    skills API. The stub is a starting point, not an auto-applied change."""
    ftype = candidate["finding_type"]
    title = candidate.get("title") or ftype.replace("_", " ").title()
    sev = candidate.get("top_severity", "medium")
    conf = candidate.get("confirmations", 0)
    return (
        "---\n"
        f"id: {candidate['proposed_skill_id']}\n"
        f"title: {title}\n"
        "phase: scan\n"
        f"when_to_use: Target surfaces resembling previously-confirmed {title.lower()} "
        f"({ftype}); this pattern was confirmed in {conf} independent runs.\n"
        "tools_available: []   # fill in the governed tool_ids that detect/validate this\n"
        f"confidence: {'high' if conf >= 3 else 'medium'}\n"
        "---\n"
        f"# {title}\n\n"
        f"Recurring confirmed finding ({ftype}), severity ~{sev}. Captured by the learnings "
        "loop after repeated confirmation.\n\n"
        "## Steps\n"
        "1. (describe the detection/validation steps that confirmed this class)\n\n"
        "## Expected Evidence\n"
        "- (what proves it — request/response, extracted data)\n\n"
        "## Pass/Fail\n"
        "- Fail when (decidable condition); otherwise pass.\n"
    )
