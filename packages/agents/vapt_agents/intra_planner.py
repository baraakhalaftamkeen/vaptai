"""Intra-phase planner with stagnation detection (ARTEX integration Phase 1).

The intra-phase planner sits between scan iterations, reads the exploration graph,
and decides whether the current plan is making progress or needs adjustment.

Stagnation detection: normalize each proposed action to a canonical form and
compare against already-tried actions.  When too many proposed actions are
repeats or low-novelty, the planner either re-plans or signals that the phase
should wrap up early.

This module is consumed by the replan_checkpoint node wired into the LangGraph
engagement graph, between the scan self-loop exit and the probe_services node.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from .coverage_gate import evaluate_coverage, format_coverage_gaps
from .exploration import graph_overview, list_facts
from .phases import _WAF_EVASION_CANDIDATES


@dataclass
class StagnationReport:
    score: float
    total_actions: int
    unique_actions: int
    repeat_actions: int
    no_finding_streak: int
    recommendation: str  # "continue" | "replan" | "wrap_up"


@dataclass
class ReplanDecision:
    should_replan: bool
    reason: str
    stagnation: StagnationReport
    new_plan: list[dict] | None = None


def _action_signature(tool_id: str, args: dict) -> str:
    """Canonical hash for deduplication. Strips volatile fields (target is always
    scope-derived) and hashes the remainder so we can tell if a proposed action
    is effectively a repeat of something already tried."""
    stable = {k: v for k, v in sorted(args.items()) if k != "target"}
    blob = f"{tool_id}:{json.dumps(stable, sort_keys=True)}"
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def compute_stagnation(
    db: Session,
    run_id: str,
    plan_items: list[dict],
    *,
    waf_detected: bool = False,
) -> StagnationReport:
    """Score how stagnant the current plan has become by comparing remaining
    plan items against the exploration graph's recorded facts.

    When *waf_detected* is True the scoring is adjusted: failures from
    signature-heavy tools (nuclei, dalfox, xxe_probe …) are expected —
    the WAF blocked them, not the target being exhausted — so they count
    less toward the no-finding streak and the overall score is capped
    to prefer *replan* over *wrap_up*."""
    facts = list_facts(db, run_id, phase="scan", limit=200)

    executed_sigs: set[str] = set()
    no_finding_streak = 0
    counting_streak = True

    for f in facts:
        if f.source_tool:
            sig = _action_signature(f.source_tool, {})
            executed_sigs.add(sig)
        if counting_streak:
            if "no findings" in (f.summary or "").lower() or "not executed" in (f.summary or "").lower():
                # WAF-blocked tools failing with "no findings" is expected —
                # don't let them inflate the streak that kills replanning.
                if waf_detected and f.source_tool in _WAF_EVASION_CANDIDATES:
                    continue
                no_finding_streak += 1
            else:
                counting_streak = False

    planned_sigs = []
    for item in plan_items:
        sig = _action_signature(item.get("tool_id", ""), item.get("args", {}))
        planned_sigs.append(sig)

    unique = set(planned_sigs) - executed_sigs
    repeats = len(planned_sigs) - len(unique)

    total = len(planned_sigs)
    if total == 0:
        return StagnationReport(
            score=0.0, total_actions=0, unique_actions=0,
            repeat_actions=0, no_finding_streak=no_finding_streak,
            recommendation="wrap_up",
        )

    repeat_ratio = repeats / total
    streak_penalty = min(no_finding_streak * 0.1, 0.5)
    score = round(min(repeat_ratio + streak_penalty, 1.0), 3)

    if waf_detected:
        # Behind a WAF, high stagnation means "WAF is blocking payloads",
        # not "target is exhausted". Prefer replanning over wrapping up
        # so the LLM can pivot to alternative tools / evasion strategies.
        if score >= 0.7:
            recommendation = "replan"
        elif score >= 0.4:
            recommendation = "replan"
        else:
            recommendation = "continue"
    else:
        if score >= 0.7:
            recommendation = "wrap_up"
        elif score >= 0.4:
            recommendation = "replan"
        else:
            recommendation = "continue"

    return StagnationReport(
        score=score,
        total_actions=total,
        unique_actions=len(unique),
        repeat_actions=repeats,
        no_finding_streak=no_finding_streak,
        recommendation=recommendation,
    )


def should_replan(
    db: Session,
    run_id: str,
    plan_items: list[dict],
    replan_count: int = 0,
    max_replans: int = 2,
    *,
    waf_detected: bool = False,
) -> ReplanDecision:
    """Decide whether to request a replan from the LLM planner.

    Called by the replan_checkpoint node after the scan loop exits. If the
    stagnation score is high enough and we haven't replanned too many times,
    we recommend a replan. The actual LLM call is done by the caller (the
    graph node) using the existing plan_scan() infrastructure."""
    stagnation = compute_stagnation(db, run_id, plan_items, waf_detected=waf_detected)

    if replan_count >= max_replans:
        return ReplanDecision(
            should_replan=False,
            reason=f"replan budget exhausted ({replan_count}/{max_replans})",
            stagnation=stagnation,
        )

    if stagnation.recommendation == "replan":
        return ReplanDecision(
            should_replan=True,
            reason=f"stagnation score {stagnation.score} — "
                   f"{stagnation.repeat_actions} repeat actions, "
                   f"{stagnation.no_finding_streak} consecutive no-finding steps",
            stagnation=stagnation,
        )

    if stagnation.recommendation == "wrap_up":
        return ReplanDecision(
            should_replan=False,
            reason=f"stagnation too high ({stagnation.score}) — wrap up phase",
            stagnation=stagnation,
        )

    return ReplanDecision(
        should_replan=False,
        reason="plan is making progress",
        stagnation=stagnation,
    )


def build_replan_context(db: Session, run_id: str, *, target: str = "") -> str:
    """Build the context block that the LLM planner will receive when replanning.

    Contains the exploration graph overview so the planner knows what has been
    tried and what was found, enabling it to propose genuinely new actions.
    Also includes coverage gap analysis when available."""
    overview = graph_overview(db, run_id, max_facts=30, max_tokens=3000)

    coverage_block = ""
    gate = evaluate_coverage(db, run_id, target=target)
    gaps = format_coverage_gaps(gate)
    if gaps:
        coverage_block = f"\n\n{gaps}"

    return (
        "The scan has stagnated. Review what has been tried and found so far, "
        "then propose NEW actions that cover gaps in the assessment.\n\n"
        f"{overview}"
        f"{coverage_block}\n\n"
        "Rules:\n"
        "- Do NOT repeat tools that already executed with the same args.\n"
        "- Focus on untested attack surfaces and unexplored services.\n"
        "- Prioritize filling coverage gaps listed above.\n"
        "- If nothing novel can be tried, return an empty steps array."
    )
