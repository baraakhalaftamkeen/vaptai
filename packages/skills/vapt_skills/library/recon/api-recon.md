---
id: recon-api-recon
title: API endpoint reconnaissance
phase: recon
when_to_use: >-
  The target has a web application with an SPA or API backend. Use this skill
  to enumerate backend API endpoints, frontend routes, and UI trigger points
  through static JS analysis and dynamic crawling. Covers REST, GraphQL, and
  WebSocket surfaces.
tools_available: [katana, feroxbuster, arjun, http_probe, vapt_browser_fetch]
target_kinds: [web]
auth_sensitive: true
mitre_attack: [T1595.002, T1595.003]
cwe: []
owasp: [A01:2021]
confidence: high
version: 1
---

## Workflow

1. **Static harvest** — crawl the SPA bundle with `katana -jc -d 5` to extract
   JS-embedded API paths, routes, and lazy-loaded chunks.
2. **Route brute** — `feroxbuster` with a targeted wordlist against `/api/`
   prefixes to find unlinked endpoints.
3. **Parameter discovery** — `arjun` on each discovered endpoint to enumerate
   query and body parameters.
4. **Dynamic verification** — `vapt_browser_fetch` to load the SPA, trigger
   navigation events, and record XHR/fetch traffic that static analysis misses.
5. **Probe** — `http_probe` to verify which endpoints respond and capture
   response metadata (status, headers, content-type).

## Notes
- For SPAs, the JS bundle is the primary source of API paths. Static analysis
  extracts ~70-80% of endpoints; dynamic crawling fills in runtime-assembled URLs.
- GraphQL endpoints are detected by `/graphql` path patterns and introspection probes.
- Auth-gated routes require the authenticated scan context; flag them for the
  `scan-web-authenticated` skill to follow up.
