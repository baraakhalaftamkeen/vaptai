"""Regression: the SPA/WAF-fallback endpoint discovery must seed the app's REAL
harvested auth routes (e.g. OWASP Juice Shop's /rest/user/login) so that the
generic form_map consumers — weak_cred, stored_xss, csrf — target them.

Run ad173bd6 missed admin123 because weak_cred_probe was dispatched only against
the conventional _API_PROBE_PATHS guesses (/api/auth/login, /api/v1/sessions, …),
which 404/500 on Juice Shop, while the real /rest/user/login (harvested from the
JS bundle, and used successfully by auth_bypass) was never added to the synthetic
form_map. These tests lock in the contract the fix relies on: a harvested login
endpoint becomes a usable, first-ordered POST login form.
"""
from __future__ import annotations

from vapt_orch.graph.engagement import _build_synthetic_form_map


def _harvested_login_ep(url: str) -> dict:
    """The endpoint dict shape engagement.py builds for a harvested login route."""
    return {
        "url": url,
        "category": "login",
        "get_status": 200,
        "post_status": 0,
        "fields": [
            {"name": "email", "type": "email"},
            {"name": "password", "type": "password"},
        ],
        "content_type": "application/json",
        "is_json_api": True,
    }


def test_harvested_login_becomes_post_login_form():
    """A harvested login endpoint yields a POST form with email+password — the
    exact shape weak_cred/stored_xss/csrf consume to target the real login."""
    em = _build_synthetic_form_map([_harvested_login_ep(
        "http://localhost:3001/rest/user/login")])[0]
    assert em.url.endswith("/rest/user/login")
    assert em.forms, "harvested login must produce a FormSpec"
    form = em.forms[0]
    assert form.method == "post"
    assert form.enctype == "application/json"
    names = {f.name for f in form.fields}
    assert {"email", "password"} <= names


def test_real_login_ordered_before_conventional_guesses():
    """The fix PREPENDS harvested routes so a dispatch budget reaches the real
    login first, ahead of the conventional /api/auth/* guesses."""
    conventional = [{
        "url": "http://localhost:3001/api/auth/login", "category": "login",
        "get_status": 500, "post_status": 500, "fields": [
            {"name": "email", "type": "email"},
            {"name": "password", "type": "password"}],
        "content_type": "application/json", "is_json_api": True,
    }]
    merged = [_harvested_login_ep("http://localhost:3001/rest/user/login")] + conventional
    entries = _build_synthetic_form_map(merged)
    urls = [e.url for e in entries]
    assert urls[0].endswith("/rest/user/login")
    # the conventional guess is still present (not dropped), just after the real one
    assert any(u.endswith("/api/auth/login") for u in urls)
