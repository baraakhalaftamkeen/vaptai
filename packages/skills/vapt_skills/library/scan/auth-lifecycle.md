---
id: scan-auth-lifecycle
title: Authentication lifecycle testing
phase: scan
when_to_use: >-
  Test the FULL authentication lifecycle beyond the login form itself. Covers
  logout/token revocation, rate limiting on login, email enumeration via signup,
  password change and reset flows, JWT token analysis (algorithm, expiry,
  storage), and weak password policy at registration. Use after session_probe
  has tested cookie flags and session fixation — this skill picks up where
  session_probe stops.
tools_available: [auth_lifecycle_probe, session_probe, auth_bypass_probe, vapt_http_fetch]
target_kinds: [web]
auth_sensitive: true
mitre_attack: [T1078, T1110, T1589]
cwe: [CWE-307, CWE-521, CWE-613, CWE-640, CWE-203]
owasp: [A02:2021, A04:2021, A07:2021]
confidence: high
version: 1
---

## Workflow

1. **Auth lifecycle probe** — `auth_lifecycle_probe` with `login_url` and
   optionally `signup_url`. This single probe tests:
   - Logout endpoint existence (tries 10+ common paths like /api/auth/logout,
     /logout, /api/auth/signout)
   - Token invalidation after logout (if logout exists, is old token still valid?)
   - Rate limiting on login (25 rapid-fire attempts, checks for 429/lockout,
     parses x-ratelimit-* headers)
   - Email enumeration via signup (registers existing vs new email, compares
     error messages for distinguishable responses)
   - Password change endpoint existence (tries PUT/POST/PATCH on /api/auth/password,
     /api/auth/change-password, /api/me/password, etc.)
   - Password reset flow (tries /api/auth/forgot-password, /api/auth/reset-password;
     detects if reset requires authentication — broken recovery)
   - JWT analysis (decodes header+payload, checks algorithm, computes TTL,
     detects body-only token return = localStorage storage)
   - Weak password policy at signup (tries 'password', '12345678', 'qwerty123')

2. **Cross-reference session_probe** — session_probe tests cookie flags and
   fixation; auth_lifecycle_probe tests the rest. Together they cover the full
   auth surface.

3. **Manual follow-up for chaining** — if auth_lifecycle_probe finds both
   "weak rate limiting" and "no lockout", note that credential stuffing is
   feasible. If it finds "JWT long expiry" + "no logout", note that stolen
   tokens persist for the full TTL with no revocation path.

## Thinking guidance for the LLM agent

When you see a web application with JWT authentication:
- **Always check localStorage vs cookie** — if the login response returns a
  token in the JSON body with NO Set-Cookie header, the frontend MUST store
  it in localStorage. This means any XSS = instant token theft.
- **Always check JWT expiry** — decode the token (base64), look at `exp - iat`.
  7+ days is HIGH risk when combined with no logout/revocation.
- **Always probe for logout** — many SPAs simply delete the token client-side
  without ever telling the server. If no server-side logout exists, the token
  is valid until expiry even after the user "logs out."
- **Always test signup separately from login** — signup endpoints often have
  weaker validation (no rate limiting, no password complexity, different error
  messages that leak user existence).

## Notes
- Rate limiting headers (x-ratelimit-limit, x-ratelimit-remaining) are
  informational — the real test is whether the server actually blocks you
  with a 429 after exceeding the limit.
- Password reset that requires authentication is a broken recovery flow —
  users locked out of their accounts cannot recover them.
- Email enumeration via signup is HIGH severity because it enables targeted
  credential stuffing (attacker knows which emails have accounts).
