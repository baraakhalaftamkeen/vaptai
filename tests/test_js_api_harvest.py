"""Deterministic JS-bundle API-route harvest.

Discovery varied run-to-run (run 086c3a74 found /rest/memories and
/rest/products/search one run but not the next), so NoSQL / search-SQLi / PII
were probed only when the live crawl happened to hit those routes. The harvester
already mines the app's JS bundle for auth routes; these tests lock in that it
ALSO surfaces every /api/ and /rest/ route — including template-literal paths
like `${host}/rest/products/search` — so they can be seeded into discovery on
every run.
"""
from __future__ import annotations

from vapt_agents import web_login as wl


def test_embedded_regex_catches_template_literal_path():
    # SPA builds the search route as a template literal; the path is mid-string.
    js = "const u = `${this.hostServer}/rest/products/search?q=${t}`;"
    hits = [m.group(0) for m in wl._API_EMBEDDED_RE.finditer(js)]
    assert "/rest/products/search" in hits


def test_embedded_regex_stops_at_template_delimiters():
    js = "`${h}/rest/products/${id}/reviews`"
    hits = [m.group(0) for m in wl._API_EMBEDDED_RE.finditer(js)]
    # stops at ${id}; yields the parent resource (the NoSQL probe synthesizes
    # /reviews from this root), never a path containing the ${...} token.
    assert "/rest/products" in hits
    assert not any("$" in h or "{" in h for h in hits)


def test_api_path_re_matches_api_and_rest_and_graphql():
    assert wl._API_PATH_RE.search("/api/Users")
    assert wl._API_PATH_RE.search("/rest/memories")
    assert wl._API_PATH_RE.search("/graphql")
    assert not wl._API_PATH_RE.search("/assets/i18n/en.json")


def test_get_harvested_api_paths_returns_absolute_from_cache(monkeypatch):
    base = "http://harvest-test.local"
    # Pre-populate the cache so no network fetch happens.
    wl._harvested_api_paths[base] = ["/rest/products/search", "/rest/memories",
                                     "/rest/products", "/api/Users"]
    urls = wl.get_harvested_api_paths(base)
    assert f"{base}/rest/products/search" in urls
    assert f"{base}/rest/memories" in urls
    assert all(u.startswith(base) for u in urls)


def test_get_harvested_api_paths_empty_on_unreachable(monkeypatch):
    base = "http://unreachable.invalid"
    wl._harvested_api_paths.pop(base, None)
    # Force the harvest to no-op by pointing it at an unresolvable host.
    monkeypatch.setattr(wl, "_harvest_js_auth_endpoints",
                        lambda *a, **k: ([], []))
    assert wl.get_harvested_api_paths(base) == []


def test_multiservice_auth_endpoint_synthesis(monkeypatch):
    """Microservices SPA stores the route relative ("api/auth/signup") and the
    service prefix separately ("identity/"); the harvest must synthesize the full
    /identity/api/auth/signup (+ login) by joining discovered bases x routes."""
    import requests
    js = ('og="identity/",ig="workshop/",lg="community/";'
          'var S={SIGNUP:"api/auth/signup",LOGIN:"api/auth/login"};'
          'var routes=[{path:"/signup"},{path:"/login"}];')
    html = '<script src="/static/js/main.deadbeef.js"></script>'

    class _R:
        def __init__(self, text):
            self.text = text
            self.status_code = 200
            self.content = text.encode()

    def _fake_get(self, url, **kw):
        return _R(js) if url.endswith(".js") else _R(html)

    monkeypatch.setattr(requests.Session, "get", _fake_get)
    wl._harvested_auth_paths.pop("http://ms.test", None)
    reg, login = wl._harvest_js_auth_endpoints("http://ms.test")
    assert "/identity/api/auth/signup" in reg
    assert "/identity/api/auth/login" in login
    # service prefixes come from the bundle, not a hardcoded list
    assert "/workshop/api/auth/signup" in reg


def test_multiservice_resource_route_synthesis(monkeypatch):
    """Resource routes (not just auth) must be synthesized service-prefixed too, so
    BOLA/mass-assign/NoSQL get e.g. /identity/api/v2/vehicle, /workshop/api/shop/orders."""
    import requests
    js = ('og="identity/",ig="workshop/";'
          'var E={VEHICLE:"api/v2/vehicle/location",ORDERS:"api/shop/orders",'
          'DASH:"api/v2/user/dashboard"};')
    html = '<script src="/static/js/main.c0ffee00.js"></script>'

    class _R:
        def __init__(self, text):
            self.text = text
            self.status_code = 200
            self.content = text.encode()

    monkeypatch.setattr(requests.Session, "get",
                        lambda self, url, **kw: _R(js if url.endswith(".js") else html))
    wl._harvested_api_paths.pop("http://ms2.test", None)
    wl._harvested_auth_paths.pop("http://ms2.test", None)
    paths = wl.get_harvested_api_paths("http://ms2.test")
    assert "http://ms2.test/identity/api/v2/vehicle/location" in paths
    assert "http://ms2.test/workshop/api/shop/orders" in paths
    assert "http://ms2.test/identity/api/v2/user/dashboard" in paths


def test_openapi_spec_harvest_surfaces_auth_routes(monkeypatch):
    """A pure-API app with no JS bundle (e.g. VAmPI) names routes only in its
    OpenAPI spec; harvesting /openapi.json must surface login/register."""
    import json as _json
    import requests
    spec = _json.dumps({"openapi": "3.0.0", "paths": {
        "/users/v1/login": {"post": {}},
        "/users/v1/register": {"post": {}},
        "/users/v1/{username}": {"get": {}},
        "/books/v1": {"get": {}},
    }})

    class _R:
        def __init__(self, text, code=200):
            self.text = text
            self.status_code = code
            self.content = text.encode()

    def _fake_get(self, url, **kw):
        if url.rstrip("/").endswith("/openapi.json"):
            return _R(spec)
        if url.endswith(".js"):
            return _R("", 404)
        return _R("<html></html>")  # homepage: no bundle

    monkeypatch.setattr(requests.Session, "get", _fake_get)
    wl._harvested_auth_paths.pop("http://api.test", None)
    wl._harvested_api_paths.pop("http://api.test", None)
    reg, login = wl._harvest_js_auth_endpoints("http://api.test")
    assert "/users/v1/login" in login
    assert "/users/v1/register" in reg
