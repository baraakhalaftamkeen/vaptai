---
id: scan-api-security
title: API security testing
phase: scan
when_to_use: >-
  Authorized offensive testing of REST, GraphQL, or WebSocket APIs beyond recon.
  Covers authentication and authorization flaws (BOLA, IDOR, BFLA), JWT and
  OAuth weaknesses, GraphQL-specific abuse, input validation, business logic
  issues, rate-limit confusion, and excessive data exposure.
tools_available: [vapt_http_probe, idor_probe, nuclei_dast, csrf_probe, session_probe, auth_bypass_probe]
target_kinds: [web]
auth_sensitive: true
mitre_attack: [T1190, T1078]
cwe: [CWE-285, CWE-639, CWE-862, CWE-863, CWE-347]
owasp: [A01:2021, A02:2021, A03:2021, A04:2021, A05:2021]
confidence: high
version: 1
---

## Workflow

1. **BOLA/IDOR** — `idor_probe` on resource endpoints with two user contexts
   to verify horizontal access control. Swap object references (IDs, UUIDs, slugs)
   between accounts.
2. **Session analysis** — `session_probe` to test session management: token
   predictability, fixation, cookie flags, expiry, and concurrent session limits.
3. **Auth bypass** — `auth_bypass_probe` for authentication flaws: forced
   browsing, role escalation, missing auth on API endpoints, and privilege checks.
4. **Input validation** — `vapt_http_probe` with injection payloads on discovered
   parameters: SQLi, NoSQLi, command injection, SSRF via URL parameters.
5. **CSRF** — `csrf_probe` on state-changing endpoints to verify token/origin checks.
6. **DAST scan** — `nuclei_dast` with API-focused templates for known
   vulnerability patterns in REST and GraphQL endpoints.

## Notes
- Always use two distinct user sessions for IDOR testing: owner vs non-owner.
- GraphQL batching can bypass per-query rate limits; test `[{query1},{query2}]`.
- Excessive data exposure often hides in verbose API responses that return more
  fields than the UI renders — compare response body to what the frontend uses.
