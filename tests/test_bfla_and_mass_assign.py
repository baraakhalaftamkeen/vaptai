"""Generic mass-assignment (follow-up read confirmation) + BFLA cross-user write.

Covers registry wiring, in-scope argv building, and the discovery-driven pure
helpers that make both probes app-agnostic (no hardcoded routes). The live network
confirmation paths (VAmPI etc.) are exercised separately; these lock the
deterministic contract so a refactor can't silently make them target-specific.
"""
from __future__ import annotations

import importlib.util
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_tools.registry import (REGISTRY, _build_bfla_write_probe,
                                 _build_mass_assign_probe)

_WB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "workers", "bin")


def _load(name: str):
    path = os.path.join(_WB, name)
    loader = SourceFileLoader(name.replace("-", "_"), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- registry

def test_both_probes_registered_p2():
    for pid in ("mass_assign_probe", "bfla_write_probe"):
        spec = REGISTRY.get(pid)
        assert spec is not None
        assert spec.policy_class.name == "P2_INTRUSIVE"


def test_mass_assign_passes_login_url_in_scope():
    argv = _build_mass_assign_probe({
        "target": "localhost",
        "urls": "http://localhost:5001/users/v1/register",
        "login_url": "http://localhost:5001/users/v1/login",
    })
    assert "--login-url" in argv
    assert "http://localhost:5001/users/v1/login" in argv


def test_mass_assign_drops_offscope_login_url():
    argv = _build_mass_assign_probe({
        "target": "localhost",
        "urls": "http://localhost:5001/users/v1/register",
        "login_url": "http://evil.com/login",
    })
    assert "--login-url" not in argv


def test_bfla_requires_register_and_login():
    with pytest.raises(ValueError):
        _build_bfla_write_probe({"target": "localhost",
                                 "urls": "http://localhost:5001/x"})


def test_bfla_rejects_offscope_register():
    with pytest.raises(ValueError):
        _build_bfla_write_probe({"target": "localhost",
                                 "register_url": "http://evil.com/register",
                                 "login_url": "http://localhost:5001/users/v1/login"})


def test_bfla_argv_scopes_urls():
    argv = _build_bfla_write_probe({
        "target": "localhost",
        "register_url": "http://localhost:5001/users/v1/register",
        "login_url": "http://localhost:5001/users/v1/login",
        "urls": "http://localhost:5001/users/v1/{username},http://evil.com/x",
    })
    assert "--register-url" in argv and "--login-url" in argv
    urls = argv[argv.index("--urls") + 1]
    assert "localhost" in urls and "evil.com" not in urls


# --------------------------------------------------------------------------- mass-assign helpers

def test_mass_assign_cred_has_username_email_password():
    mod = _load("vapt-mass-assign-probe")
    u, e, p = mod._cred()
    assert u and "@" in e and len(p) >= 6
    assert e.startswith(u)  # email derived from username → login works either way


def test_mass_assign_find_token_any_shape():
    mod = _load("vapt-mass-assign-probe")
    tok = "a" * 20
    assert mod._find_token({"auth_token": tok}) == tok
    assert mod._find_token({"data": {"accessToken": tok}}) == tok
    assert mod._find_token({"message": "ok"}) == ""


def test_mass_assign_escalated_in_matches_only_our_account():
    mod = _load("vapt-mass-assign-probe")
    body = {"users": [
        {"username": "someoneelse", "admin": True},        # not ours → ignored
        {"username": "maXYZ", "email": "maXYZ@test.local", "admin": True},
    ]}
    hits = mod._escalated_in(body, "maXYZ", "maXYZ@test.local")
    assert any(h.startswith("admin=") for h in hits)
    # a record that is ours but NOT escalated must not match
    assert mod._escalated_in({"username": "maXYZ", "admin": False},
                             "maXYZ", "maXYZ@test.local") == []


# --------------------------------------------------------------------------- bfla helpers

def test_bfla_collection_prefix_drops_register_segment():
    mod = _load("vapt-bfla-write-probe")
    base, coll = mod._collection_prefix("http://h:5001/users/v1/register")
    assert base == "http://h:5001"
    assert coll == "/users/v1"


def test_bfla_object_bases_derived_and_templated():
    mod = _load("vapt-bfla-write-probe")
    bases = mod._object_bases(
        "http://h:5001/users/v1/register",
        ["http://h:5001/users/v1/{username}", "http://h:5001/orders/42"],
        "victimB",
    )
    # collection/{ident} derived from the register URL
    assert "http://h:5001/users/v1/victimB" in bases
    # discovered templated path → victim id substituted into the placeholder
    assert "http://h:5001/users/v1/victimB" in bases
    # numeric per-object segment → victim id substituted (generic, not app-specific)
    assert any(b.endswith("/orders/victimB") for b in bases)


def test_bfla_register_candidates_derive_siblings():
    mod = _load("vapt-bfla-write-probe")
    # a harvested collection root must still resolve to the real register route
    cands = mod._register_candidates("http://h:5001/users/v1")
    assert "http://h:5001/users/v1" in cands
    assert "http://h:5001/users/v1/register" in cands
    assert "http://h:5001/users/v1/signup" in cands
    # comma-separated candidates are all expanded
    multi = mod._register_candidates("http://h:5001/a,http://h:5001/b/register")
    assert "http://h:5001/a/register" in multi
    assert "http://h:5001/b/register" in multi


def test_bfla_argv_keeps_inscope_register_list():
    argv = _build_bfla_write_probe({
        "target": "localhost",
        "register_url": "http://localhost:5001/users/v1,http://evil.com/r,http://localhost:5001/users/v1/register",
        "login_url": "http://localhost:5001/users/v1/login",
    })
    regs = argv[argv.index("--register-url") + 1]
    assert "evil.com" not in regs
    assert "http://localhost:5001/users/v1/register" in regs


def test_bfla_object_bases_never_targets_foreign_literal():
    mod = _load("vapt-bfla-write-probe")
    bases = mod._object_bases(
        "http://h:5001/users/v1/register",
        ["http://h:5001/users/v1/realadmin/password"],  # concrete foreign name
        "victimB",
    )
    # a literal non-placeholder, non-numeric segment is left alone → we never
    # write to a real third-party account's object.
    assert not any("realadmin" in b and "victimB" not in b for b in bases)
