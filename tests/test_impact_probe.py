"""Proof-of-impact extraction probe — registry wiring, scope, and the pure
oracle/injection helpers that keep it app-agnostic and low-FP.

The live exploit paths (SSRF->internal flag, LFI, SSTI, cmd-injection) are
verified against real benchmarks; these lock the deterministic contract: the
success oracle only fires on a real secret/passwd/metadata signature, and
injection points come from discovery, not hardcoded app routes.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_impact_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-impact-probe")


def _load():
    loader = SourceFileLoader("vapt_impact_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("impact_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_urls():
    argv = _build_impact_probe({
        "target": "localhost",
        "urls": "http://localhost:8080/r?url=x,http://evil.com/y",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls


def test_argv_requires_urls():
    with pytest.raises(ValueError):
        _build_impact_probe({"target": "localhost"})


def test_oracle_only_fires_on_real_proof():
    mod = _load()
    # a real flag/secret token -> secret hit
    assert mod._classify("...FLAG{abc-123}...") == ("secret", "FLAG{abc-123}")
    assert mod._classify("x key{s3cr3t_value}")[0] == "secret"
    # /etc/passwd signature -> passwd
    assert mod._classify("root:x:0:0:root:/root:/bin/bash")[0] == "passwd"
    # cloud metadata signature -> metadata
    assert mod._classify('{"ami-id":"ami-123"}')[0] == "metadata"
    # ordinary content -> nothing (low FP)
    assert mod._classify("<html>welcome to the trading platform</html>") == (None, "")
    assert mod._classify("flagstaff is a city") == (None, "")


def test_param_injection_replaces_not_appends():
    mod = _load()
    out = mod._with_param("http://h/r?url=orig&a=1", "url", "http://internal/")
    assert "url=http%3A%2F%2Finternal%2F" in out
    assert "a=1" in out
    assert "orig" not in out


def test_cmdi_append_preserves_base_value():
    mod = _load()
    out = mod._append_param("http://h/ping?host=1.1.1.1", "host", ";cat /flag")
    assert "1.1.1.1" in out and "cat" in out


def test_injectable_points_prefers_paramd_and_scopes_host():
    mod = _load()
    urls, bases = mod._injectable_points(
        "localhost",
        "http://localhost/a,http://localhost/b?x=1,http://evil.com/c?y=2")
    assert all("evil.com" not in u for u in urls)
    # the param-bearing URL sorts before the param-less one
    assert urls[0].endswith("?x=1")
    assert any(b == "http://localhost" for b in bases)


def test_ssrf_values_include_internal_and_metadata():
    mod = _load()
    vals = mod._ssrf_values()
    assert any("internal-service" in v for v in vals)
    assert any("169.254.169.254" in v for v in vals)
    assert any(v.startswith("file://") for v in vals)
