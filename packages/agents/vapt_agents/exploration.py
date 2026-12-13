"""Exploration graph — persistent cross-phase knowledge store.

Adapted from ARTEX's exploration graph pattern: workers record structured facts
after every tool execution, and the intra-phase planner reads the accumulated
knowledge to decide what to do next.  Facts are observations, not instructions;
target-derived content is wrapped in DataEnvelope before reaching the planner.

The ExplorationStore is stateless (db session injected per call) and can be used
from any phase node or agent.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from vapt_persistence.models import ExplorationFact

FactKind = Literal["fact", "finding_link", "coverage", "hint", "intent"]
Confidence = Literal["observed", "inferred", "target_response"]
Source = Literal["tool_output", "target_response", "inference", "operator"]


def record_fact(
    db: Session,
    *,
    run_id: str,
    phase: str,
    summary: str,
    detail: str = "",
    evidence: str = "",
    confidence: Confidence = "observed",
    source: Source = "tool_output",
    source_tool: str = "",
    tags: list[str] | None = None,
    kind: FactKind = "fact",
) -> ExplorationFact:
    """Write one structured fact to the exploration graph."""
    fact = ExplorationFact(
        run_id=run_id,
        phase=phase,
        kind=kind,
        summary=summary[:1000],
        detail=detail[:4000],
        evidence=evidence[:2000],
        confidence=confidence,
        source=source,
        source_tool=source_tool,
        tags=json.dumps(tags or []),
    )
    db.add(fact)
    db.flush()
    return fact


def record_coverage(
    db: Session,
    *,
    run_id: str,
    phase: str,
    summary: str,
    wordlist: dict | None = None,
    nested_paths: dict | None = None,
    parameters: dict | None = None,
    methods: dict | None = None,
    js_review: dict | None = None,
) -> ExplorationFact:
    """Record a structured coverage proof artifact."""
    detail_obj = {
        "wordlist": wordlist or {},
        "nested_paths": nested_paths or {},
        "parameters": parameters or {},
        "methods": methods or {},
        "js_review": js_review or {},
    }
    return record_fact(
        db,
        run_id=run_id,
        phase=phase,
        summary=summary,
        detail=json.dumps(detail_obj),
        confidence="observed",
        source="tool_output",
        kind="coverage",
    )


def list_facts(
    db: Session,
    run_id: str,
    *,
    phase: str | None = None,
    kind: str | None = None,
    limit: int = 50,
) -> list[ExplorationFact]:
    """Query facts, newest first. Optional phase/kind filter."""
    q = select(ExplorationFact).where(ExplorationFact.run_id == run_id)
    if phase:
        q = q.where(ExplorationFact.phase == phase)
    if kind:
        q = q.where(ExplorationFact.kind == kind)
    q = q.order_by(ExplorationFact.created_at.desc()).limit(limit)
    return list(db.execute(q).scalars().all())


def fact_count(db: Session, run_id: str) -> int:
    q = select(func.count(ExplorationFact.id)).where(ExplorationFact.run_id == run_id)
    return db.execute(q).scalar() or 0


def graph_overview(
    db: Session,
    run_id: str,
    *,
    max_facts: int = 20,
    max_tokens: int = 2000,
) -> str:
    """Compact situational summary for the planner prompt.

    Groups facts by phase, newest first.  Coverage artifacts are rendered
    separately.  Bounded to roughly max_tokens worth of text.
    """
    all_facts = list_facts(db, run_id, limit=max_facts * 2)
    coverages = [f for f in all_facts if f.kind == "coverage"]
    facts = [f for f in all_facts if f.kind != "coverage"][:max_facts]

    total = fact_count(db, run_id)
    lines: list[str] = []
    lines.append(f"[Exploration graph: {total} facts total, showing {len(facts)} most recent]")

    by_phase: dict[str, list[ExplorationFact]] = {}
    for f in facts:
        by_phase.setdefault(f.phase or "unknown", []).append(f)

    for phase_name in ("recon", "scan", "webvuln", "validate", "attack"):
        phase_facts = by_phase.get(phase_name, [])
        if not phase_facts:
            continue
        lines.append(f"\n## {phase_name} ({len(phase_facts)} facts)")
        for f in phase_facts:
            conf = f"[{f.confidence}]" if f.confidence != "observed" else ""
            tool = f" ({f.source_tool})" if f.source_tool else ""
            lines.append(f"- {f.summary}{tool} {conf}".rstrip())
            if f.evidence:
                lines.append(f"  evidence: {f.evidence[:200]}")

    if coverages:
        lines.append(f"\n## Coverage artifacts ({len(coverages)})")
        for c in coverages:
            lines.append(f"- {c.summary}")
            if c.detail:
                try:
                    d = json.loads(c.detail)
                    if d.get("wordlist"):
                        lines.append(f"  wordlist: {d['wordlist'].get('name', '?')} "
                                     f"({d['wordlist'].get('pct', '?')}%)")
                    if d.get("methods"):
                        tested = d["methods"].get("tested", [])
                        missing = d["methods"].get("missing", [])
                        lines.append(f"  methods tested: {', '.join(tested)}"
                                     f"{' | missing: ' + ', '.join(missing) if missing else ''}")
                except (json.JSONDecodeError, TypeError):
                    pass

    result = "\n".join(lines)
    # Rough token estimate: ~4 chars per token
    if len(result) > max_tokens * 4:
        result = result[: max_tokens * 4] + "\n[... truncated]"
    return result


def prior_run_facts(
    db: Session,
    run_id: str,
    *,
    limit: int = 30,
    kinds: tuple[str, ...] = ("fact", "finding_link", "coverage"),
) -> list[ExplorationFact]:
    """Load exploration facts from PRIOR runs of the same engagement.

    Used for cross-run learning: the planner sees what earlier runs discovered
    so it can skip redundant actions and focus on new surface. Returns []
    cleanly on first run or any error (advisory context, never critical).
    """
    try:
        from vapt_persistence.models import Run as _Run
        current_run = db.execute(
            select(_Run).where(_Run.id == run_id)
        ).scalars().first()
        if current_run is None or not getattr(current_run, "engagement_id", None):
            return []
        engagement_id = current_run.engagement_id

        prior_run_ids = db.execute(
            select(_Run.id).where(
                _Run.engagement_id == engagement_id,
                _Run.id != run_id,
            )
        ).scalars().all()
        prior_run_ids = list(prior_run_ids)
        if not prior_run_ids:
            return []

        q = (
            select(ExplorationFact)
            .where(
                ExplorationFact.run_id.in_(prior_run_ids),
                ExplorationFact.kind.in_(kinds),
            )
            .order_by(ExplorationFact.created_at.desc())
            .limit(limit)
        )
        return list(db.execute(q).scalars().all())
    except Exception:
        return []


def summarize_prior_facts(facts: list[ExplorationFact], *, max_chars: int = 3000) -> str:
    """Render prior-run facts as a compact text block for the planner prompt."""
    if not facts:
        return ""
    lines: list[str] = [f"[Prior-run exploration: {len(facts)} facts from earlier runs]"]
    for f in facts:
        tool = f" ({f.source_tool})" if f.source_tool else ""
        lines.append(f"- {f.summary}{tool}")
    result = "\n".join(lines)
    if len(result) > max_chars:
        result = result[:max_chars] + "\n[... truncated]"
    return result


def record_fact_from_scan_step(
    db: Session,
    *,
    run_id: str,
    phase: str,
    tool_id: str,
    args: dict,
    executed: bool,
    outcome_reason: str = "",
    candidate_count: int = 0,
) -> ExplorationFact | None:
    """Convenience: record a fact after scan_action() completes."""
    target = args.get("target", "")
    if executed:
        if candidate_count > 0:
            summary = f"{tool_id} against {target}: {candidate_count} candidate finding(s)"
        else:
            summary = f"{tool_id} against {target}: executed, no findings"
        confidence: Confidence = "observed"
    else:
        summary = f"{tool_id} against {target}: not executed"
        confidence = "observed"

    return record_fact(
        db,
        run_id=run_id,
        phase=phase,
        summary=summary,
        detail=outcome_reason[:2000] if outcome_reason else "",
        confidence=confidence,
        source="tool_output",
        source_tool=tool_id,
        tags=[phase, tool_id],
    )
