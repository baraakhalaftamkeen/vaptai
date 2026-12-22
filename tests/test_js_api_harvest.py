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
