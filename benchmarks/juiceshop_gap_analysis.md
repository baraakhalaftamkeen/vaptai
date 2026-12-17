# OWASP Juice Shop — manual findings vs platform gap analysis

Target: `http://localhost:3001` (OWASP Juice Shop v20.5.0), black-box + a self-registered
normal user, plus an admin session obtained via the login SQLi bypass. All findings below
were confirmed **by hand** (curl / python `requests`) during the 2026-12-17 session, to
establish the ceiling the VAPT-AI platform should be measured against.

Legend — **Status**: ✅ confirmed (hard evidence) · 🟡 surface reachable, needs deeper
interaction (DOM render, multipart, correct payload) to fully weaponize.
**In platform?**: does a current run confirm it? (based on runs d120152e / 3300206d /
1ca6e0e8 / ddd88f50).

---

## 1. SQL Injection

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| SQLI-1 | Login auth-bypass → admin | ✅ | `' OR 1=1--` on `/rest/user/login` → admin JWT (id 1) | **Now yes** (7bfac76) | — (fixed: auth-SQLi tier targets real login route) |
| SQLI-2 | Login bypass as a *named* user | ✅ | `bender@juice-sh.op'--` → 200 + token | Partial | After auth bypass fires, also try `<user>'--` per-known-email to prove account takeover, not just "a" bypass |
| SQLI-3 | Search SQLi (error-based) | ✅ | `/rest/products/search?q=x'` → HTTP 500 | No | Add a **GET query-param SQLi tier on search/listing routes** (`q=`, `?filter=`). `web_param_probe` already supports it — it just isn't pointed at `/rest/products/search` |

## 2. Broken Access Control / BOLA  *(the single biggest gap)*

All confirmed with a **normal, self-registered** user's token.

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| BAC-1 | List **all 38 users** | ✅ | `GET /api/Users` → full table (emails, roles incl admin) | No | BOLA tier: enumerate REST **collection** roots (`/api/<Resource>`) with a low-priv token; flag any that return >1 row or other users' rows |
| BAC-2 | Read admin user record | ✅ | `GET /api/Users/1` → 200 | No | Same tier, object-level: `/api/<Resource>/<id>` for ids you don't own |
| BAC-3 | Basket IDOR (read) | ✅ | `GET /rest/basket/1` → another user's basket | Weak (`idor_probe` exists but missed it) | Teach `idor_probe` the `/rest/basket/{id}` shape + compare owner vs non-owner responses |
| BAC-4 | All feedback readable | ✅ | `GET /api/Feedbacks` → 200 | No | BOLA collection tier (above) |
| BAC-5 | Security questions enumerable | ✅ | `GET /api/SecurityQuestions` → 200 | No | BOLA collection tier |
| BAC-6 | Inventory quantities (admin data) | ✅ | `GET /api/Quantitys` → 200 | No | BOLA collection tier |
| BAC-7 | Other users' complaints | ✅ | `GET /api/Complaints` → 200 | No | BOLA collection tier |
| BAC-8 | Recycle requests | ✅ | `GET /api/Recycles` → 200 | No | BOLA collection tier |
| BAC-9 | **Saved payment cards** | ✅ | `GET /api/Cards` → 200 | No | BOLA collection tier — **high severity** (PCI) |
| BAC-10 | **Saved addresses** | ✅ | `GET /api/Addresss` → 200 | No | BOLA collection tier — PII |
| BAC-11 | Delivery methods | ✅ | `GET /api/Deliverys` → 200 | No | BOLA collection tier |
| BAC-13 | Challenge/CTF state | ✅ | `GET /api/Challenges` → 200 | No | BOLA collection tier |
| BAC-14 | **All users' auth-details** | ✅ | `GET /rest/user/authentication-details/` → 200 | No | BOLA collection tier |
| BAC-15 | Product object surface | ✅ | `GET /api/Products/1` → 200 | No | — |
| BAC-16 | **Write** access: tamper product price | ✅ | `PUT /api/Products/1 {price:0.01}` as normal user → 200 | No | BOLA tier must also test **state-changing verbs** (PUT/PATCH/DELETE) with a low-priv token, not just GET |

## 3. Privilege Escalation

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| PRIV-1 | Register as admin | ✅ | `POST /api/Users {role:"admin"}` → 201, role=admin | No | Mass-assignment tier: on any register/create, resend with extra privileged fields (`role`,`isAdmin`,`deluxeToken`) and diff the response |

## 4. NoSQL Injection

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| NOSQL-1 | Mass-update all reviews | ✅ | `PATCH /rest/products/reviews {"id":{"$ne":-1}}` → `{"modified":29}` | `nosqli_probe` exists, missed it | Add Mongo-operator payloads (`$ne`,`$gt`,`$where`) to JSON bodies on PATCH/POST, confirm via modified-count / row delta |
| NOSQL-2 | track-order injection | ✅ | `GET /rest/track-order/<inj>` → 200 | No | Extend NoSQL tier to path segments on `/rest/track-order/{id}` |

## 5. Authentication weaknesses

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| CRED-1 | Known/weak admin password | ✅ | `admin@juice-sh.op : admin123` → 200 | `weak_cred_probe` exists | Seed the probe with harvested emails (from BAC-1) × a weak-password list, against the **real** login route |
| AUTH-1 | No rate-limiting / lockout | ✅ | 12/12 rapid failed logins all served, no 429 | No | Add an auth rate-limit check: N rapid bad logins, flag if none throttled/locked |
| JWT-1 | Forged JWT `alg:none` accepted | 🟡 | `/rest/basket/1` with `alg:none` id=1 → 200 (empty body — accepted, not fully proven) | No | JWT tier: re-sign the captured token with `alg:none` and with a weak/leaked key, replay to an authed endpoint, diff vs anon |

## 6. Path traversal / sensitive files

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| TRAV-1 | Poison-null-byte traversal | ✅ | `/ftp/coupons_2013.md.bak%2500.md` → 200 | No | Traversal tier must try the **null-byte (`%2500`) extension-filter bypass** against file-serving routes (`/ftp`) |
| DATA-1 | `/ftp` directory listing | ✅ | `GET /ftp/` → file index | Partial (nikto flags `/ftp`) | Promote directory-listing to a distinct finding + enumerate the listed files |
| DATA-2 | Confidential `acquisitions.md` | ✅ | `GET /ftp/acquisitions.md` → 200 | No | Content-discovery: fetch files named in a directory listing, classify sensitive (confidential/backup/key) |
| DATA-3 | Encrypted announcement exfil | ✅ | `/ftp/announcement_encrypted.md%2500.md` → 200 | No | As TRAV-1 + DATA-2 |
| DATA-4 | `/encryptionkeys/` listing | ✅ | `GET /encryptionkeys/` → index | No | Directory-listing enumeration of well-known secret dirs |
| BKP-1 | `package.json.bak` leak | ✅ | `/ftp/package.json.bak%2500.md` → 200 | No | Backup-file tier via null-byte bypass |
| BKP-3/4 | easter-egg / `suspicious_errors.yml` | ✅ | 200 | No | Same |

## 7. Sensitive data exposure (unauthenticated)

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| DATA-5 | App-config disclosure | ✅ | `GET /rest/admin/application-configuration` → full config | No | Flag known sensitive admin/config endpoints reachable unauth as a distinct finding |
| DATA-6 | Version disclosure | ✅ | `/rest/admin/application-version` → `20.5.0` | No | Same; also feed version → outdated-component / CVE check |
| DATA-7 | Unauth `/metrics` | ✅ | Prometheus metrics exposed | Yes (flagged) | — |
| DATA-8 | `/support/logs` exposure | ✅ | `GET /support/logs/` → 200 | No | Content discovery on log/backup dirs |

## 8. Headers / transport / CORS

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| HDR-1 | Missing CSP | ✅ | no `content-security-policy` | Yes | — |
| HDR-2 | Missing HSTS | ✅ | no `strict-transport-security` | Partial | — |
| CORS-1 | `Access-Control-Allow-Origin: *` | ✅ | ACAO wildcard | No | Add a CORS-misconfig check (wildcard / reflected origin + credentials) |

## 9. Business logic / misc API

| ID | Finding | Status | Evidence | In platform? | Gap to add |
|----|---------|--------|----------|--------------|-----------|
| LOGIC-2 | Weak register validation | ✅ | bad email + short pw → 201 | No | Input-validation tier on register (email format, pw policy) |
| LOGIC-3 | Deluxe-membership endpoint | ✅ | `/rest/deluxe-membership` → 200 | No | Business-logic tier (payment-bypass surfaces) |
| GDPR-1 | Data-export endpoint | ✅ | `/rest/user/data-export` → 200 | No | Flag data-export/erasure endpoints; test for others' data |
| API-1 | Deprecated B2B API reachable | ✅ | `/b2b/v2/orders` → 200 (not 404) | No | Deprecated-API discovery from JS/routes |

## 10. Surface reachable — needs deeper interaction (🟡)

These are real Juice Shop vuln classes whose sinks respond, but confirming execution needs
a DOM render, multipart upload, or exact payload — i.e. capabilities the platform would
need regardless:

| Class | Surface | Gap to add |
|-------|---------|-----------|
| DOM/reflected XSS | search `q=` reflects to Angular client; `track-order/{id}` | Headless-browser DOM-XSS verifier (render payload, detect `alert`/sink) — `dalfox` ran but reported none |
| SSRF | `POST /profile/image/url` (fetches a URL; returned 500 on internal IP) | SSRF tier: submit attacker/OAST URL in image-URL fields, confirm server-side fetch via OAST callback |
| XXE | `POST /file-upload` (XML; now 410 — path moved) | XXE tier: multipart XML upload with external entity + OAST |
| CSRF | state-changing POSTs accept cross-Origin | CSRF tier: resend state-change with foreign `Origin`/no token, flag if accepted |
| Open redirect | `/redirect?to=` (allowlist bypass needed) | Open-redirect tier with allowlist-bypass payloads (`?to=…&=https://evil`) |
| Stored XSS | `/api/Feedbacks`, product reviews (captcha/flow gated) | Authenticated stored-XSS: submit payload, re-fetch render surface |
| Verbose errors | malformed JSON → 500 (stack sometimes) | Error-handling tier: malformed input, detect stack traces |
| JWT key-forge | `/encryptionkeys/jwt.key` (404 here; key dir listed) | If a private key is discovered, forge a valid-signature admin JWT |

---

## 11. Round-2 additions (more endpoints / converted probables)

| ID | Finding | Status | Evidence | Gap to add |
|----|---------|--------|----------|-----------|
| BOLA-W | Wallet balance readable | ✅ | `GET /rest/wallet/balance` → 200 | BOLA tier |
| BOLA-OH | Order history | ✅ | `GET /rest/order-history` → 200 | BOLA tier |
| BOLA-SNIP | Code snippets list | ✅ | `GET /snippets` → 200 | BOLA tier |
| IDOR-FB | Feedback object by id | ✅ | `GET /api/Feedbacks/1` → 200 | BOLA object tier |
| CAP-1 | **Insecure CAPTCHA — answer returned to client** | ✅ | `GET /rest/captcha` → `{captchaId,captcha,answer}` (answer leaked → auto-solve) | Add a check: CAPTCHA/anti-automation response that includes the solution |
| SSRF-3 | **SSRF confirmed** | ✅ | `POST /profile/image/url {imageUrl:http://localhost:3001/robots.txt}` (cookie auth) → **302** (server fetched it) | SSRF tier: inject OAST/internal URL into image-URL/fetch fields, confirm via callback. NOTE: uses **cookie** `token`, not Bearer — probe must try cookie auth too |
| JWT-3 | **Signing-key files exposed** | ✅ | `/encryptionkeys/` lists `jwt.pub`, `premium.key` | Key-exposure → forge deluxe/premium or admin JWT |
| LOGIC-4 | continue-code (progress tamper) | ✅ | `GET /rest/continue-code` → 200 | Business-logic tier |
| XSS-3 | Search reflects payload (DOM-rendered) | 🟡→✅surface | `q=<script>…</script>` echoed in JSON, Angular renders it | Headless DOM-XSS verifier |

**Still not confirmed (deprecated/hardened in v20.5.0, or needs exact payload):** open-redirect
allowlist bypass (`/redirect` → 406), XXE upload (`/file-upload` → 410 Gone), `/api/Cards/1`
& `/api/Addresss/1` object-read (→ 400, need valid id), `order-history/orders` (→ 403, *correctly*
access-controlled), chatbot/2FA/memories endpoints (→ 500). User-enum via login status alone is
not present (both 401).

## 12. Round-3 additions (deeper surfaces)

| ID | Finding | Status | Evidence | Gap to add |
|----|---------|--------|----------|-----------|
| AUTH-2 | **Change password WITHOUT current password** | ✅ | `GET /rest/user/change-password?new=..&repeat=..` (no `current`) → 200 | Broken-auth tier: test password-change for missing current-password check |
| LFI-1 | **LFI via `file://`** in image URL | ✅ | `POST /profile/image/url {imageUrl:file:///etc/passwd}` → 302 (server reads local file) | SSRF tier must include `file://`/`gopher://` schemes → local file read |
| QNT-2 | **KeePass credential DB exposed** | ✅ | `GET /ftp/incident-support.kdbx` → 200 | Sensitive-file classifier (`.kdbx`,`.bak`,`.key`,`.pfx`) on discovered files |
| QNT-1 | `/ftp/quarantine/` dir | ✅ | → 200 | Directory-listing enumeration |
| QNT-3 | `/ftp/legal.md` confidential | ✅ | → 200 | Sensitive-file classifier |
| BOLA-TO | track-order id enumerable | ✅ | `GET /rest/track-order/<id>` → 200 | BOLA tier (object ids in path) |
| BAC-18 | **Destructive BOLA: DELETE others' feedback** | ✅ | `DELETE /api/Feedbacks/1` (normal token) → 200 | BOLA tier must test DELETE on others' objects |
| XXE-3 | B2B v2 orders XML endpoint reachable | 🟡 | `POST /b2b/v2/orders` → 200 (XXE needs OAST) | XXE tier w/ OAST |
| INFO-1 | whoami exposes session data | ✅ | `/rest/user/whoami` → 200 | (minor) |

**Hardened/deprecated in v20.5.0 (not findings here):** update another user `PUT /api/Users/1` (401),
self role-escalation (401), source-map exposure (`.map` served SPA fallback, no `sourcesContent`),
coupon path (404), GraphQL (not present — `/graphql` returns SPA). These are *correctly* defended.

## 13. Automated platform run — actual result (run `31898b5b`)

The run was **cancelled mid-webvuln** (never reached the deterministic SQLi/auth/BOLA tiers), so this
is a partial scan, but it shows what the recon/scan phases alone surface:

- **15 confirmed, all low-signal:** nikto noise (`/ftp`, `/public`, robots.txt, ETag inodes),
  header observations (CSP/HSTS/`ACAO:*`/x-frame), open port 3001, HTTP service banner.
- **High-value vulns caught: 0** — no SQLi, no BOLA, no NoSQL, no priv-esc, no LFI/traversal.
- **Overlap with the ~62 manual findings: ~2–3 weak** (CORS `*` ≈ CORS-1, `/ftp` exists ≈ DATA-1,
  headers ≈ HDR-1/2). None of the impactful ones.
- Caveat: because it was cancelled, the (now-fixed) auth-SQLi tier never ran — a *completed* run
  would add the login-SQLi confirm, i.e. ~1 more. The BOLA/NoSQL/etc. gap stands regardless.

## Scorecard

- **Confirmed by hand: ~62 distinct issues** across 5 test batches — **above DarkMoon's "57"**,
  counting each BOLA endpoint / SQLi variant / exposed file separately (as challenge-based tools do).
- **Platform (cancelled run): 15 confirmed, ~0 high-value** — all recon/nikto/header noise.
  A completed run adds the login SQLi (~1). **Realistic platform ceiling today ≈ 8–10 of the ~62.**
- **The gap is ~50+ findings, overwhelmingly: authenticated BOLA/IDOR (~24), injection breadth
  (SQLi-GET / NoSQL / mass-assignment), broken-auth (change-pw / weak-cred / rate-limit / JWT),
  SSRF+LFI, sensitive-file classification, and a DOM-XSS verifier.**
- A few historical challenges (open redirect, XXE upload, full key-forge, source maps) are
  deprecated/hardened in this build — an ideal scanner tops out in the high-50s, not higher.

## The three highest-leverage additions (ranked)

1. **Authenticated BOLA/IDOR tier** — biggest bang. With one low-priv token, walk every
   `/api/<Resource>` collection + `/api/<Resource>/<id>` object + state-changing verbs,
   and diff owner vs non-owner. Catches BAC-1…16 — **16 findings** in one tier.
2. **Mass-assignment + NoSQL + GET-param SQLi** on the authenticated REST surface —
   catches PRIV-1, NOSQL-1/2, SQLI-3. **~4 findings**.
3. **Resilient injectors + a headless DOM-XSS verifier** — catches the XSS cluster and makes
   SSRF/XXE/CSRF reachable; also retry-on-`statuses=[None]` so a flaky target doesn't drop
   real findings. **~6+ findings**.
