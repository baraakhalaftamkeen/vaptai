"""Coverage quality gates (ARTEX integration Phase 3).

Before marking a target surface "done", the planner must provide structured
proof that the assessment was thorough. Adapted from ARTEX's record_coverage
pattern which requires 5 proofs:

  1. Wordlist run — which wordlist, what % completed
  2. Nested paths — were subdirectories explored
  3. Parameters — were query/body params discovered and tested
  4. HTTP method matrix — were all relevant methods tried
  5. JS review — were JavaScript bundles analyzed for hidden endpoints

The gate reads ExplorationFact records (kind="coverage") and returns a
structured assessment of what has and hasn't been covered, along with a
pass/fail decision. This integrates with the intra_planner to prevent
premature phase completion.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from .exploration import list_facts


@dataclass
class CoverageProof:
    name: str
    present: bool
    detail: dict = field(default_factory=dict)
    note: str = ""


@dataclass
class CoverageGateResult:
    target: str
    passed: bool
    score: float
    proofs: list[CoverageProof]
    missing: list[str]
    summary: str


_PROOF_NAMES = ("wordlist", "nested_paths", "parameters", "methods", "js_review")


def _parse_coverage_detail(raw: str) -> dict:
    try:
        return json.loads(raw) if raw else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _check_wordlist(d: dict) -> CoverageProof:
    wl = d.get("wordlist", {})
    if not wl:
        return CoverageProof("wordlist", False, note="no wordlist run recorded")
    pct = wl.get("pct", 0)
    return CoverageProof(
        "wordlist",
        present=True,
        detail=wl,
        note=f"{wl.get('name', '?')}: {pct}% complete",
    )


def _check_nested_paths(d: dict) -> CoverageProof:
    np = d.get("nested_paths", {})
    if not np:
        return CoverageProof("nested_paths", False, note="no nested path exploration recorded")
    discovered = np.get("discovered", 0)
    explored = np.get("explored", 0)
    return CoverageProof(
        "nested_paths",
        present=True,
        detail=np,
        note=f"{explored}/{discovered} subdirectories explored",
    )


def _check_parameters(d: dict) -> CoverageProof:
    p = d.get("parameters", {})
    if not p:
        return CoverageProof("parameters", False, note="no parameter testing recorded")
    return CoverageProof(
        "parameters",
        present=True,
        detail=p,
        note=f"{p.get('params_tested', 0)} params tested across "
             f"{p.get('endpoints_with_params', 0)} endpoints",
    )


def _check_methods(d: dict) -> CoverageProof:
    m = d.get("methods", {})
    if not m:
        return CoverageProof("methods", False, note="no HTTP method matrix recorded")
    tested = m.get("tested", [])
    missing = m.get("missing", [])
    return CoverageProof(
        "methods",
        present=True,
        detail=m,
        note=f"tested: {', '.join(tested)}"
             + (f" | missing: {', '.join(missing)}" if missing else ""),
    )


def _check_js_review(d: dict) -> CoverageProof:
    js = d.get("js_review", {})
    if not js:
        return CoverageProof("js_review", False, note="no JS review recorded")
    analyzed = js.get("analyzed", 0)
    found = js.get("bundles_found", 0)
    return CoverageProof(
        "js_review",
        present=True,
        detail=js,
        note=f"{analyzed}/{found} JS bundles analyzed, "
             f"{js.get('endpoints_extracted', 0)} endpoints extracted",
    )


_CHECKERS = {
    "wordlist": _check_wordlist,
    "nested_paths": _check_nested_paths,
    "parameters": _check_parameters,
    "methods": _check_methods,
    "js_review": _check_js_review,
}


def evaluate_coverage(
    db: Session,
    run_id: str,
    *,
    target: str = "",
    min_proofs: int = 3,
) -> CoverageGateResult:
    """Evaluate coverage quality for a run.

    Reads all coverage-kind ExplorationFacts and checks which of the 5 proof
    categories have been recorded. The gate passes when at least `min_proofs`
    of the 5 are present (default 3 — a pragmatic threshold that allows partial
    coverage for targets where some proofs don't apply, e.g. no JS bundles)."""
    coverage_facts = list_facts(db, run_id, kind="coverage", limit=50)

    merged: dict = {}
    for fact in coverage_facts:
        d = _parse_coverage_detail(fact.detail)
        for key in _PROOF_NAMES:
            if key in d and d[key] and key not in merged:
                merged[key] = d[key]

    proofs: list[CoverageProof] = []
    for name in _PROOF_NAMES:
        checker = _CHECKERS[name]
        proofs.append(checker(merged))

    present_count = sum(1 for p in proofs if p.present)
    missing = [p.name for p in proofs if not p.present]
    score = round(present_count / len(_PROOF_NAMES), 2) if _PROOF_NAMES else 0.0
    passed = present_count >= min_proofs

    if passed:
        summary = f"Coverage gate passed: {present_count}/{len(_PROOF_NAMES)} proofs present"
    else:
        summary = (
            f"Coverage gate FAILED: only {present_count}/{len(_PROOF_NAMES)} proofs "
            f"(need {min_proofs}). Missing: {', '.join(missing)}"
        )

    return CoverageGateResult(
        target=target,
        passed=passed,
        score=score,
        proofs=proofs,
        missing=missing,
        summary=summary,
    )


def format_coverage_gaps(gate_result: CoverageGateResult) -> str:
    """Render a compact text block for the planner prompt, listing what
    coverage is still missing so the planner can propose actions to fill gaps."""
    if gate_result.passed:
        return ""
    lines = ["Coverage gaps that need addressing:"]
    for proof in gate_result.proofs:
        if not proof.present:
            lines.append(f"- {proof.name}: {proof.note}")
    return "\n".join(lines)
