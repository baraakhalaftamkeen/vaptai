"""Deterministic CVSS v3.1 base-score calculator.

"The LLM proposes the vector; this module computes the score." A model (or the
NVD feed, or the finding catalog) may suggest a CVSS vector string, but the base
score and severity band are computed here in ordinary, testable code — never by a
model and never hand-entered — so identical vectors always yield identical scores
and a finding's severity is re-derivable from its evidence.

Implements the official FIRST.ORG CVSS v3.1 base-metric equations
(https://www.first.org/cvss/v3.1/specification-document, section 7.1). v3.0 vectors
use the same base equations and are accepted.

Public API:
    base_score(vector)          -> float | None   (None if the vector is unparseable)
    severity_band(score)        -> str            (info/low/medium/high/critical)
    score_from_vector(vector)   -> (score, band)  convenience pair
"""
from __future__ import annotations

import math

# Base-metric weights (FIRST.ORG CVSS v3.1 spec, §7.4 metric values).
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
# Privileges Required depends on Scope: the "Changed" column differs for L/H.
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector: str) -> dict[str, str] | None:
    """Parse a CVSS v3.x vector string into its base metrics, or None if invalid.

    Accepts an optional ``CVSS:3.1/`` or ``CVSS:3.0/`` prefix; ignores temporal /
    environmental metrics; requires all eight base metrics to be present and valid."""
    if not vector or not isinstance(vector, str):
        return None
    metrics: dict[str, str] = {}
    for part in vector.strip().split("/"):
        if ":" not in part:
            continue
        key, _, val = part.partition(":")
        key, val = key.strip().upper(), val.strip().upper()
        if key == "CVSS":            # version token, e.g. CVSS:3.1
            if val not in ("3.0", "3.1"):
                return None
            continue
        metrics[key] = val
    tables = {"AV": _AV, "AC": _AC, "UI": _UI, "S": {"U", "C"},
              "C": _CIA, "I": _CIA, "A": _CIA}
    for m in _REQUIRED:
        v = metrics.get(m)
        if v is None:
            return None
        if m == "PR":
            if v not in _PR_UNCHANGED:
                return None
        elif m == "S":
            if v not in tables["S"]:
                return None
        elif v not in tables[m]:
            return None
    return metrics


def _roundup(x: float) -> float:
    """CVSS v3.1 Roundup (spec Appendix A): round UP to one decimal, avoiding the
    binary-float error that a naive ceil would introduce."""
    int_input = round(x * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    """Compute the CVSS v3.1 base score (0.0–10.0) from a vector string.

    Returns None when the vector cannot be parsed, so callers can fall back to a
    feed-supplied score rather than silently scoring 0."""
    m = parse_vector(vector)
    if m is None:
        return None
    scope_changed = m["S"] == "C"
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
    iss = 1.0 - ((1.0 - _CIA[m["C"]]) * (1.0 - _CIA[m["I"]]) * (1.0 - _CIA[m["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    raw = 1.08 * (impact + exploitability) if scope_changed else (impact + exploitability)
    return _roundup(min(raw, 10.0))


def severity_band(score: float | None) -> str:
    """CVSS v3.1 qualitative severity rating (spec §5): the FIRST.ORG bands, which
    match NVD's. Kept here so the band is derived in the same place as the score."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "info"
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0.0:
        return "low"
    return "info"


def score_from_vector(vector: str) -> tuple[float | None, str]:
    """Convenience: (base_score, severity_band). Band is 'info' when unparseable."""
    s = base_score(vector)
    return s, severity_band(s)
