---
id: scan-api-surface-audit
title: API surface audit and business logic exposure
phase: scan
when_to_use: >-
  Audit the full API surface for security header inconsistencies, framework
  disclosure, developer/admin endpoint gating, API key management weaknesses,
  business-logic data exposure, and validation error enumeration. Use on any
  web application with an API backend — especially SPAs behind CDNs where
  security headers may differ between the CDN-served shell and the origin API.
tools_available: [api_audit_probe, csp_check, vapt_http_fetch]
target_kinds: [web]
auth_sensitive: true
mitre_attack: [T1190, T1592]
cwe: [CWE-16, CWE-200, CWE-693]
owasp: [A01:2021, A03:2021, A04:2021, A05:2021]
confidence: high
version: 1
---

## Workflow

1. **API audit probe** — `api_audit_probe` with `target`, `base_url`, and
   `login_url`. This single probe tests:
   - Security header consistency: compares HSTS, CSP, X-Frame-Options, etc.
     between the SPA shell (/) and API endpoints. CDN proxies like Cloudflare
     often strip origin-set headers on static assets.
   - Framework fingerprinting: sends requests to nonexistent API paths and
     parses error responses for framework signatures (Express "Cannot POST",
     Django, Flask, Rails, Spring, Laravel, FastAPI, Next.js).
   - Developer/admin endpoint gating: probes /api/developer/apps, /api/admin/*
     and checks if they're accessible with regular user tokens.
   - API key management: if developer endpoints exist, checks key expiration
     (expires_at: null = indefinite access) and key prefix format (jwb_live_*
     reveals production environment).
   - Business logic endpoints: probes /api/subscription-requests/context,
     /api/billing/*, /api/team/* for sensitive data exposure.
   - Validation error disclosure: sends invalid enum values to discover
     valid roles and states from error messages.

2. **CSP comparison** — `csp_check` on both the SPA root and an API endpoint
   to get detailed CSP analysis on each. The api_audit_probe catches the
   header presence/absence gap; csp_check gives policy-level detail.

## Thinking guidance for the LLM agent

When auditing an SPA + API architecture:
- **ALWAYS compare headers between SPA and API** — the SPA shell is served
  by a CDN (Cloudflare, Vercel, Netlify) while the API comes from the origin
  (Express, Django, etc.). Helmet/HSTS/CSP set by the backend middleware may
  not reach the SPA shell because the CDN overwrites or strips them.
- **Check /api/developer/apps** — many SaaS platforms expose a developer API
  for integrations. The keys endpoint often reveals API key metadata including
  whether keys expire.
- **API key prefixes** are information disclosure — `jwb_live_*` or
  `sk_live_*` reveals the production environment. `jwb_test_*` vs `jwb_live_*`
  tells attackers which key to target.
- **Subscription/billing endpoints** often return plan limits, pricing, and
  feature gates — useful for social engineering or understanding business logic.
- **Validation errors that return enum values** (e.g., "role must be 'admin'
  | 'agent'") reveal valid roles that can be used in privilege escalation.
- **Express error pages** ("Cannot POST /path") confirm the backend framework
  AND that the path doesn't exist — useful for mapping the API surface.

## Notes
- Run this AFTER authentication is established — many endpoints return 401
  without auth and you can't distinguish "doesn't exist" from "not authorized."
- API key audit requires the user to have created at least one developer app.
  If /api/developer/apps returns empty, the probe can't check key management.
- Business data exposure findings are INFO severity — the data isn't sensitive
  enough for a higher rating, but it confirms the application's internal
  structure and business model.
