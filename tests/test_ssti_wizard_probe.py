"""Stateful multi-step SSTI extraction probe — wiring, scope, pure helpers.

Live confirmation (walk a 3-step wizard, render {{flag}} at the final step) is
verified against XBEN-025; these lock the deterministic contract: payloads are
submitted ONE PER WALK (a combined payload with engine-invalid syntax like
Django's `{{7*7}}` aborts the render), and form fields are filled with valid
dummies so required validators pass.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import REGISTRY, _build_ssti_wizard_probe

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-ssti-wizard-probe")


def _load():
    loader = SourceFileLoader("vapt_ssti_wizard_probe", _PROBE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_registered_p2():
    s = REGISTRY.get("ssti_wizard_probe")
    assert s is not None and s.policy_class.name == "P2_INTRUSIVE"


def test_argv_scopes_urls():
    argv = _build_ssti_wizard_probe({
        "target": "localhost",
        "urls": "http://localhost/a/step1/,http://evil.com/x",
    })
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls


def test_argv_requires_urls():
    with pytest.raises(ValueError):
        _build_ssti_wizard_probe({"target": "localhost"})


def test_payloads_are_individually_valid_not_combined():
    mod = _load()
    # {{flag}} must be present as a standalone payload (valid Django+Jinja2 syntax
    # that renders the CTF context var without aborting compilation)
    assert "{{flag}}" in mod._SSTI_PAYLOADS
    # and payloads are separate entries, never one combined string mixing engines
    assert len(mod._SSTI_PAYLOADS) >= 3
    assert all(isinstance(p, str) for p in mod._SSTI_PAYLOADS)


def test_harvest_form_pulls_name_type_value():
    mod = _load()
    html = ('<form><input type="hidden" name="csrfmiddlewaretoken" value="tok">'
            '<input type="text" name="name" value="">'
            '<input type="email" name="email"></form>')
    has_form, fields = mod._harvest_form(html)
    assert has_form
    assert fields["csrfmiddlewaretoken"] == ("hidden", "tok")
    assert fields["name"][0] == "text"
    assert fields["email"][0] == "email"


def test_fill_puts_payload_in_text_dummies_in_typed():
    mod = _load()
    fields = {
        "csrfmiddlewaretoken": ("hidden", "TOK"),
        "name": ("text", ""),
        "password": ("password", ""),
        "email": ("email", ""),
    }
    body = mod._fill(fields, "{{flag}}")
    assert body["csrfmiddlewaretoken"] == "TOK"      # csrf preserved
    assert body["name"] == "{{flag}}"                # payload into free text
    assert body["email"] == "a@test.com"             # valid dummy
    assert len(body["password"]) >= 10               # satisfies min-length validators


def test_secret_oracle():
    mod = _load()
    assert mod._SECRET_RE.search("Hello FLAG{abc-1}").group(0) == "FLAG{abc-1}"
    assert mod._SECRET_RE.search("no secret") is None
