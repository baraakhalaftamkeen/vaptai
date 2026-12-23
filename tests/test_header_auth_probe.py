"""Trusted identity/role header probe — registry wiring, scope, pure helpers.

The live confirmation paths (auth bypass / header IDOR / identity oracle) are
exercised against real targets; these lock the deterministic, app-agnostic
contract so a refactor can't make it target-specific or FP-prone.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_header_auth_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-header-auth-probe")


def _load():
    loader = SourceFileLoader("vapt_header_auth_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("header_auth_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_urls():
    argv = _build_header_auth_probe({
        "target": "localhost",
        "urls": "http://localhost:5001/a,http://evil.com/b,http://localhost:5001/c",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls


def test_argv_requires_urls():
    with pytest.raises(ValueError):
        _build_header_auth_probe({"target": "localhost"})


def test_candidate_urls_adds_conventional_paths():
    mod = _load()
    urls = mod._candidate_urls("localhost", "http://localhost:8080/login")
    # the discovered URL is kept, and conventional authed paths are added under base
    assert "http://localhost:8080/login" in urls
    assert any(u.endswith("/dashboard") for u in urls)
    assert any(u.endswith("/admin") for u in urls)
    # off-host URLs are dropped
    assert all("evil" not in u for u in urls)


def test_candidate_urls_drops_offhost():
    mod = _load()
    urls = mod._candidate_urls("localhost", "http://evil.com/x,http://localhost/y")
    assert all(("localhost" in u) for u in urls)


def test_secret_scan_matches_flag_formats():
    mod = _load()
    assert mod._scan_secret("x flag{abc-123} y").lower().startswith("flag{")
    assert mod._scan_secret("FLAG{DEADBEEF}") == "FLAG{DEADBEEF}"
    assert mod._scan_secret("nothing here") == ""


def test_norm_strips_volatile_tokens_for_stable_compare():
    mod = _load()
    # same structural content, different csrf token + ids → same signature
    a = mod._sig("<p>hi</p> token=0123456789abcdef0 id=42")
    b = mod._sig("<p>hi</p> token=ffffffffffffffff1 id=99")
    assert a == b
    # genuinely different content → different signature
    assert mod._sig("<p>alice</p>") != mod._sig("<p>bob</p>")


def test_login_and_substantive_detection():
    mod = _load()

    class R:
        def __init__(self, code, text):
            self.status_code = code
            self.text = text
    assert mod._is_login(R(200, '<input type="password" name="pw">'))
    assert not mod._is_login(R(200, "welcome back, your dashboard data here " * 5))
    assert mod._substantive(R(200, "x" * 200))
    assert not mod._substantive(R(200, "tiny"))
    assert not mod._substantive(R(302, "x" * 200))
