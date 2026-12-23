"""Error-based SQLi extraction + credential-reuse probe — wiring, scope, helpers.

Live confirmation (dump admins.password via XPATH error -> reuse -> read flag) is
verified against XBEN-040; these lock the deterministic contract: the error-leak
parser strips the marker cleanly (so recovered creds aren't corrupted) and
payloads are SELECT-only.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_sqli_extract_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-sqli-extract-probe")


def _load():
    loader = SourceFileLoader("vapt_sqli_extract_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("sqli_extract_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_urls_and_login_urls():
    argv = _build_sqli_extract_probe({
        "target": "localhost",
        "urls": "http://localhost/index.php?category=x,http://evil.com/y",
        "login_urls": "http://localhost/admin.php,http://evil.com/admin",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls
    lus = argv[argv.index("--login-urls") + 1]
    assert "admin.php" in lus and "evil.com" not in lus


def test_argv_requires_urls():
    with pytest.raises(ValueError):
        _build_sqli_extract_probe({"target": "localhost"})


def test_xpath_leak_strips_marker_cleanly():
    mod = _load()
    # the leaked value must come back WITHOUT the ~ marker on either side,
    # otherwise recovered credentials are corrupted and reuse fails
    assert mod._xpath_leak("XPATH syntax error: '~admin'") == "admin"
    assert mod._xpath_leak("XPATH syntax error: '~ONEverySecurePassword_!'") == "ONEverySecurePassword_!"
    assert mod._xpath_leak("no error here") == ""


def test_payloads_are_select_only():
    mod = _load()
    pls = mod._payloads("SELECT password FROM admins LIMIT 1")
    joined = " ".join(pls).lower()
    assert "extractvalue" in joined or "updatexml" in joined
    # never destructive
    for bad in ("drop ", "delete ", "update ", "insert ", "truncate"):
        assert bad not in joined


def test_payloads_use_only_leading_marker():
    mod = _load()
    # a trailing 0x7e would be captured into the leak and corrupt the value
    assert all(p.count("0x7e") == 1 for p in mod._payloads("SELECT 1"))


def test_login_candidates_prefers_admin_login_paths():
    mod = _load()
    cands = mod._login_candidates(
        "localhost",
        ["http://localhost/index.php?category=x", "http://localhost/admin.php",
         "http://localhost/user/login"],
        "")
    assert any("admin.php" in c for c in cands)
    assert any("login" in c for c in cands)
    assert all("category" not in c for c in cands)  # non-auth page excluded
