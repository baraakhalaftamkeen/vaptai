"""Exploration facts API — per-run knowledge graph entries.

The exploration_facts table stores structured observations, inferences, and
findings collected across phases. The frontend renders these as an interactive
graph (nodes + edges derived from phase/kind/source relationships) and as a
flat facts table.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from vapt_domain.enums import Role
from vapt_persistence.models import Engagement, ExplorationFact, Run

from ..deps import CurrentUser, get_current_user, get_db, require_project_role

router = APIRouter(prefix="/api/v2/runs", tags=["exploration"])


class ExplorationFactOut(BaseModel):
    id: str
    phase: str
    kind: str
    summary: str
    detail: str
    evidence: str
    confidence: str
    source: str
    source_tool: str | None
    tags: list[str]
    created_at: str


class ExplorationGraphOut(BaseModel):
    nodes: list[ExplorationFactOut]
    edges: list[dict]


@router.get("/{run_id}/exploration-facts", response_model=list[ExplorationFactOut])
def list_exploration_facts(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[ExplorationFactOut]:
    """All exploration facts for a run, ordered by creation time."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)

    rows = db.execute(
        select(ExplorationFact)
        .where(ExplorationFact.run_id == run_id)
        .order_by(ExplorationFact.created_at)
    ).scalars().all()

    result = []
    for r in rows:
        tags = []
        if r.tags:
            try:
                import json
                tags = json.loads(r.tags)
            except (ValueError, TypeError):
                tags = [t.strip() for t in r.tags.split(",") if t.strip()]
        result.append(ExplorationFactOut(
            id=r.id,
            phase=r.phase,
            kind=r.kind,
            summary=r.summary,
            detail=r.detail or "",
            evidence=r.evidence or "",
            confidence=r.confidence or "observed",
            source=r.source or "tool_output",
            source_tool=r.source_tool,
            tags=tags,
            created_at=r.created_at.isoformat(),
        ))
    return result


@router.get("/{run_id}/exploration-graph", response_model=ExplorationGraphOut)
def exploration_graph(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> ExplorationGraphOut:
    """Exploration graph: facts as nodes with derived edges.

    Edges are inferred from relationships:
    - same phase + different kind → 'related' edge
    - same source_tool → 'derived_from' edge
    - finding kind → 'yields' edge from the fact that produced it
    """
    facts = list_exploration_facts(run_id, db, user)

    edges: list[dict] = []
    facts_by_phase: dict[str, list[ExplorationFactOut]] = {}
    for f in facts:
        facts_by_phase.setdefault(f.phase, []).append(f)

    for phase, phase_facts in facts_by_phase.items():
        for i, a in enumerate(phase_facts):
            for b in phase_facts[i + 1:]:
                if a.source_tool and a.source_tool == b.source_tool:
                    edges.append({"src": a.id, "dst": b.id, "rel": "derived_from"})
                elif a.kind != b.kind:
                    edges.append({"src": a.id, "dst": b.id, "rel": "related"})

    findings = [f for f in facts if f.kind == "finding"]
    non_findings = [f for f in facts if f.kind != "finding"]
    for finding in findings:
        for nf in non_findings:
            if nf.phase == finding.phase and nf.source_tool == finding.source_tool:
                edges.append({"src": nf.id, "dst": finding.id, "rel": "yields"})
                break

    return ExplorationGraphOut(nodes=facts, edges=edges)


@router.get("/{run_id}/capability-chains")
def capability_chains(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """Capabilities the run's CONFIRMED findings have unlocked, and the next-hop escalation
    leads derived from them (deterministic — no model call). Powers the attack-path view."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)

    from vapt_agents import capability_chain as cc
    held = cc.held_capabilities(db, run_id)
    leads = cc.unlocked_chains(db, run_id)
    return {
        "held": [{"capability": k, "findings": v} for k, v in sorted(held.items())],
        "leads": leads,
    }


@router.get("/{run_id}/attack-paths")
def attack_paths(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """Attack-path edges between PROVEN findings, each promoted to 'evidence_backed' only
    from the run's own records (shared value + ordering) or left 'possible' — no model call.
    Multi-step paths are labelled by their weakest edge."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)

    from vapt_agents import attack_path as ap
    edges = ap.build_edges(db, run_id)
    paths = ap.build_paths(db, run_id)
    return {
        "edges": edges,
        "paths": paths,
        "evidence_backed": sum(1 for e in edges if e["verdict"] == "evidence_backed"),
        "possible": sum(1 for e in edges if e["verdict"] == "possible"),
    }
