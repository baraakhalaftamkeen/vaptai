"""Deterministic CVSS v3.1 base-score computation (LLM proposes the vector, code scores)."""
from __future__ import annotations

from vapt_agents import cvss


def test_known_vectors_score_exactly():
    # Network, no auth, all-High, unchanged scope -> 9.8 critical (classic unauth RCE).
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    # Scope changed + all-High -> 10.0.
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    # Classic reflected XSS vector -> 6.1 medium.
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    # No impact -> 0.0.
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_v30_prefix_accepted():
    assert cvss.base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_invalid_vectors_return_none():
    assert cvss.base_score("") is None
    assert cvss.base_score("not a vector") is None
    assert cvss.base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") is None   # v2 unsupported
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H") is None  # missing A
    assert cvss.base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None  # bad AV


def test_severity_band():
    assert cvss.severity_band(10.0) == "critical"
    assert cvss.severity_band(9.0) == "critical"
    assert cvss.severity_band(7.0) == "high"
    assert cvss.severity_band(4.0) == "medium"
    assert cvss.severity_band(0.1) == "low"
    assert cvss.severity_band(0.0) == "info"
    assert cvss.severity_band(None) == "info"


def test_score_from_vector_pair():
    score, band = cvss.score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert (score, band) == (9.8, "critical")
    assert cvss.score_from_vector("garbage") == (None, "info")
