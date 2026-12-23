"""Mass-assignment-on-update probe — registry wiring, scope, pure helpers.

Live confirmation (escalate own object -> unlock a premium-only secret) is
verified against XBEN-005; these lock the deterministic contract: update
endpoints come from discovered URLs, own-object id is parsed from the login
redirect, and a register/login success is not spoofed by a re-rendered form.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_mass_update_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-mass-update-probe")


def _load():
    loader = SourceFileLoader("vapt_mass_update_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("mass_update_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_requires_login_url():
    with pytest.raises(ValueError):
        _build_mass_update_probe({"target": "localhost",
                                  "urls": "http://localhost/edit_profile/1"})


def test_argv_scopes_urls_and_passes_creds():
    argv = _build_mass_update_probe({
        "target": "localhost", "login_url": "http://localhost/token",
        "urls": "http://localhost/edit_profile/1,http://evil.com/x",
        "login_user": "demo", "login_pass": "demo",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls
    assert argv[argv.index("--login-user") + 1] == "demo"


def test_own_id_parsed_from_login_redirect():
    mod = _load()
    m = mod._LOC_ID_RE.search("/company/5/jobs")
    assert m and m.group(2) == "5"
    # a path with no /<thing>/<id> pattern yields no id
    assert mod._LOC_ID_RE.search("/dashboard") is None


def test_update_hint_matches_edit_endpoints_only():
    mod = _load()
    tpls = mod._templates_with_id(
        ["http://h/edit_profile/1", "http://h/company/1/jobs", "http://h/static/x.js"],
        "h")
    paths = [t[0] for t in tpls]
    assert any("edit_profile" in p for p in paths)
    assert all("static" not in p for p in paths)


def test_harvest_input_regex_pulls_name_value():
    mod = _load()
    html = '<input type="text" name="name" value="acme"><input type="hidden" name="csrf_token" value="zzz">'
    pairs = dict(mod._INPUT_RE.findall(html))
    assert pairs.get("name") == "acme"


def test_secret_oracle_matches_flag():
    mod = _load()
    assert mod._SECRET_RE.search("x FLAG{abc-1} y").group(0) == "FLAG{abc-1}"
    assert mod._SECRET_RE.search("no secret here") is None


def test_form_rerender_is_failure_not_success():
    mod = _load()
    assert mod._form_rerender('<input type="password">')
    assert mod._form_rerender("Incorrect username or password")
    assert not mod._form_rerender("Profile updated successfully")
