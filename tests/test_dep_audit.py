"""Dependency-audit (SCA) probe: registry wiring, argv scope, manifest parsing,
normalization, and catalog titles. The OSV.dev network path is validated live;
these cover the deterministic contract.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest
from vapt_tools.registry import REGISTRY, _build_dep_audit_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-dep-audit-probe")


def _load_probe():
    # Extensionless bin script: use an explicit source loader.
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader("vapt_dep_audit_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    spec = REGISTRY.get("dep_audit_probe")
    assert spec is not None
    assert spec.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_base_and_urls():
    argv = _build_dep_audit_probe({
        "target": "localhost",
        "base_url": "http://localhost:3001",
        "urls": "http://localhost:3001/ftp/package-lock.json.bak%2500.md",
    })
    assert "--base-url" in argv and "--urls" in argv


def test_argv_rejects_offscope_base():
    with pytest.raises(ValueError):
        _build_dep_audit_probe({"target": "localhost", "base_url": "http://evil.com/"})


def test_parse_package_lock_v3_exact_versions():
    mod = _load_probe()
    body = json.dumps({"packages": {
        "": {"name": "app"},
        "node_modules/adm-zip": {"version": "0.5.16"},
        "node_modules/body-parser": {"version": "1.18.3"},
    }})
    deps = mod._parse_manifest("package-lock.json", "npm", body)
    assert ("npm", "adm-zip", "0.5.16") in deps
    assert ("npm", "body-parser", "1.18.3") in deps


def test_parse_package_json_strips_range():
    mod = _load_probe()
    body = json.dumps({"dependencies": {"body-parser": "~1.18", "cors": "^2.8.5"}})
    deps = mod._parse_manifest("package.json", "npm", body)
    vers = {p: v for (_e, p, v) in deps}
    assert vers["body-parser"].startswith("1.18")
    assert vers["cors"] == "2.8.5"


def test_normalize_promotes_vulnerable_dependency():
    from vapt_agents.normalize import normalize
    out = json.dumps({"findings": [{
        "type": "vulnerable_dependency", "severity": "high",
        "url": "http://x/ftp/package-lock.json", "param": "adm-zip@0.5.16",
        "confirmed": True, "evidence": "8 advisories"}], "trace": []})
    obs = normalize("dep_audit_probe", [{"stdout": out}])
    assert len(obs) == 1
    assert (obs[0].detail or {}).get("confirmed") is True


def test_catalog_clean_title_and_owasp_a06():
    from vapt_agents import finding_catalog as fc
    ft, entry = fc.lookup("dep_audit_probe: vulnerable_dependency at http://x",
                          {"class": "vulnerable_dependency"})
    title = fc.human_title(ft, "")
    assert "dep_audit_probe" not in title
    assert "dependency" in title.lower()
    assert any("A06" in o for o in (entry or {}).get("owasp", []))
