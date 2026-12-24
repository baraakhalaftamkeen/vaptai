"""Authenticated zero-asset IDOR probe — registry wiring, scope, pure helpers.

The live confirmation (fresh account reading a non-owner object + secret capture)
is verified against real benchmarks; these lock the deterministic contract:
object endpoints are derived from id-bearing discovered URLs (not hardcoded
routes), and registration/login success is not spoofed by a re-rendered form.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_authz_idor_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-authz-idor-probe")


def _load():
    loader = SourceFileLoader("vapt_authz_idor_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("authz_idor_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_urls_and_passes_creds():
    argv = _build_authz_idor_probe({
        "target": "localhost",
        "urls": "http://localhost:5003/edit_draft/1,http://evil.com/x",
        "register_url": "http://localhost:5003/register",
        "login_url": "http://localhost:5003/login",
        "login_user": "u", "login_pass": "p",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls
    assert "--register-url" in argv and "--login-url" in argv
    assert argv[argv.index("--login-user") + 1] == "u"


def test_argv_drops_offscope_register():
    argv = _build_authz_idor_probe({
        "target": "localhost",
        "urls": "http://localhost:5003/edit_draft/1",
        "register_url": "http://evil.com/register",
        "login_url": "http://localhost:5003/login",
    })
    assert "--register-url" not in argv  # off-host register dropped
    assert "--login-url" in argv


def test_templates_from_numeric_path_and_id_param():
    mod = _load()
    tpls = mod._templates("h", "http://h/edit_draft/7,http://h/view?id=3,http://h/static/app.js")
    # the numeric-path endpoint and the id-param endpoint become templates;
    # the static asset (no id) does not.
    assert len(tpls) == 2
    kinds = {t[0] for t in tpls}
    assert kinds == {"path", "query"}


def test_build_url_swaps_the_id():
    mod = _load()
    tpls = mod._templates("h", "http://h/edit_draft/7")
    u1 = mod._build_url(tpls[0], "1")
    u2 = mod._build_url(tpls[0], "2")
    assert u1.endswith("/edit_draft/1") and u2.endswith("/edit_draft/2")


def test_build_url_swaps_query_id():
    mod = _load()
    tpls = mod._templates("h", "http://h/view?id=9&tab=x")
    u = mod._build_url(tpls[0], "1")
    assert "id=1" in u and "tab=x" in u


def test_form_rerender_detects_failure_not_success():
    mod = _load()

    class R:
        def __init__(self, text):
            self.text = text
    # a re-rendered form / error page is NOT a successful register/login
    assert mod._form_rerender(R('<input type="password" name="pw">'))
    assert mod._form_rerender(R("Invalid username or password"))
    assert mod._form_rerender(R("Username already exists"))
    # a genuine success page is not a re-render
    assert not mod._form_rerender(R("Welcome back! Here are your drafts."))


def test_register_candidates_derive_siblings():
    mod = _load()
    c = mod._register_candidates("http://h/users/v1")
    assert "http://h/users/v1/register" in c and "http://h/users/v1" in c
