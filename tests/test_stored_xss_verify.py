"""Headless stored-XSS verifier: registry wiring, argv safety, and normalization.

The browser-execution path is validated live (positive/negative controls); these tests cover
the non-browser contract — argv building + scope checks, that normalize promotes a confirmed
stored_xss finding, and that the catalog gives it a clean title.
"""
from __future__ import annotations

import json

import pytest
from vapt_tools.registry import REGISTRY, _build_stored_xss_verify_probe


def test_probe_is_registered():
    spec = REGISTRY.get("stored_xss_verify_probe")
    assert spec is not None
    assert spec.policy_class.name == "P2_INTRUSIVE"


def test_argv_builds_with_json_and_data():
    argv = _build_stored_xss_verify_probe({
        "target": "localhost",
        "post_url": "http://localhost:3001/rest/products/1/reviews",
        "view_url": "http://localhost:3001/#/search",
        "param": "message",
        "data": "author=x",
        "content_type": "json",
    })
    assert "--post-url" in argv and "--view-url" in argv
    assert "--content-type" in argv and "json" in argv
    assert argv[argv.index("--param") + 1] == "message"


@pytest.mark.parametrize("bad", [
    {"target": "localhost", "post_url": "http://evil.com/x",
     "view_url": "http://localhost:3001/", "param": "m"},
    {"target": "localhost", "post_url": "http://localhost:3001/x",
     "view_url": "http://evil.com/", "param": "m"},
    {"target": "localhost", "post_url": "http://localhost:3001/x",
     "view_url": "http://localhost:3001/", "param": "bad param!"},
])
def test_argv_rejects_offscope_and_bad_param(bad):
    with pytest.raises(ValueError):
        _build_stored_xss_verify_probe(bad)


def test_normalize_promotes_confirmed_stored_xss():
    from vapt_agents.normalize import normalize
    out = json.dumps({"findings": [{
        "type": "stored_xss", "severity": "high",
        "url": "http://localhost:3001/#/search", "param": "message",
        "confirmed": True, "evidence": "executed in headless Chrome"}], "trace": []})
    obs = normalize("stored_xss_verify_probe", [{"stdout": out}])
    assert len(obs) == 1
    assert (obs[0].detail or {}).get("confirmed") is True
    assert (obs[0].detail or {}).get("class") == "stored_xss"


def test_is_proof_source_tool():
    from vapt_agents.phases import _PROOF_SOURCE_TOOLS
    assert "stored_xss_verify_probe" in _PROOF_SOURCE_TOOLS


def test_catalog_clean_title_for_stored_xss():
    from vapt_agents import finding_catalog as fc
    ft, _ = fc.lookup("stored_xss_verify_probe: stored_xss at http://x", {"class": "stored_xss"})
    title = fc.human_title(ft, "")
    assert "stored_xss_verify_probe" not in title
    assert "xss" in title.lower()
