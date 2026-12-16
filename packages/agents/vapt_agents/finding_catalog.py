"""Human-readable finding catalog — the single source of truth for how a finding TYPE is
named, described, rated and remediated.

The scanners emit terse, tool-prefixed titles (``service_audit: smtp_user_enumeration at
smtp://1.2.3.4:25``) and sometimes mis-rate severity at the source (e.g. a missing
password-change endpoint is not "high"). This catalog maps a finding *type* to a clear
title, a plain-English description, impact, remediation, a calibrated default severity and
CWE/OWASP refs — so the findings page, the run view and the report all read clearly and
rate consistently, with or without the LLM enrichment pass on top.

`lookup()` derives the type from a finding's observation detail (`class`/`category`) or by
parsing the tool-prefixed title, then returns the catalog entry (or a de-slugged generic
fallback). Keep this deterministic and offline-safe; the LLM only *refines* on top of it.
"""
from __future__ import annotations

import re

# Acronyms that should stay upper-cased when de-slugging an unknown type.
_ACRONYMS = {
    "smtp", "ftp", "dns", "imap", "pop3", "tls", "ssl", "csp", "csrf", "xss", "ssrf",
    "jwt", "waf", "dom", "pii", "api", "url", "cve", "http", "https", "ip", "cors",
    "idor", "rce", "sqli", "sql", "ssti", "xxe", "otp", "mfa", "2fa", "ssh",
}

# Tool prefixes the normalizers prepend as "tool: type at url" — stripped for clean titles.
_TOOL_PREFIXES = (
    "service_audit", "stack_fingerprint", "auth_lifecycle_probe", "api_audit_probe",
    "access_control_probe", "auth_bypass_probe", "webhook_probe", "csrf_probe",
    "session_probe", "pii_probe", "ssrf_probe", "nosqli_probe", "ssjs_probe",
    "dom_xss_probe", "stored_xss_probe", "idor_probe", "weak_cred_probe",
    "sqli_detect", "web_param_probe", "ssti_detect", "sstimap", "dalfox", "wapiti",
    "nuclei", "nikto",
)

# severity: calibrated default. Use the LOWEST honest rating — enrichment/validate can
# raise a specific confirmed instance, but the catalog must not inflate.
CATALOG: dict[str, dict] = {
    # --- Mail / non-HTTP service posture (service_audit) ---------------------------
    "smtp_user_enumeration": {
        "severity": "low",
        "title": "SMTP server allows username enumeration (VRFY)",
        "description": "The mail server answers VRFY/EXPN differently for valid and invalid "
                       "local users, letting an attacker confirm which usernames exist.",
        "recommendation": "Disable the VRFY and EXPN commands (Postfix: `disable_vrfy_command = yes`) "
                          "and return a uniform response for unknown and known recipients.",
        "cwe": ["CWE-204"], "owasp": ["OWASP A07:2021"],
    },
    "smtp_open_relay": {
        "severity": "critical",
        "title": "SMTP open relay",
        "description": "The mail server accepts mail from an external sender addressed to an "
                       "external recipient, so it can be abused to send spam/phishing as a third party.",
        "recommendation": "Restrict relaying to authenticated users and trusted networks only "
                          "(`smtpd_relay_restrictions`); never allow unauthenticated external-to-external relay.",
        "cwe": ["CWE-269"], "owasp": ["OWASP A05:2021"],
    },
    "smtp_no_starttls": {
        "severity": "low",
        "title": "SMTP does not offer STARTTLS",
        "description": "The SMTP service does not advertise STARTTLS, so mail submission/transfer "
                       "can occur in cleartext and be intercepted on the wire.",
        "recommendation": "Enable STARTTLS on the submission/relay ports and require TLS before AUTH.",
        "cwe": ["CWE-319"], "owasp": ["OWASP A02:2021"],
    },
    "smtp_cleartext_auth": {
        "severity": "low",
        "title": "SMTP offers authentication without TLS",
        "description": "The SMTP service advertises AUTH before STARTTLS, so credentials may be "
                       "submitted in cleartext.",
        "recommendation": "Only advertise AUTH after STARTTLS; set `smtpd_tls_auth_only = yes`.",
        "cwe": ["CWE-319"], "owasp": ["OWASP A02:2021"],
    },
    "ftp_anonymous_access": {
        "severity": "medium",
        "title": "FTP allows anonymous login",
        "description": "The FTP service accepts the anonymous account, granting unauthenticated "
                       "access to whatever files that account can read.",
        "recommendation": "Disable anonymous FTP, or restrict it to a dedicated, empty, read-only area.",
        "cwe": ["CWE-287"], "owasp": ["OWASP A07:2021"],
    },
    "ftp_banner_disclosure": {
        "severity": "info",
        "title": "FTP service banner discloses software/version",
        "description": "The FTP greeting reveals the server software and version, which aids "
                       "version-specific attack selection.",
        "recommendation": "Suppress or genericise the FTP banner (e.g. ProFTPD `ServerIdent off`).",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "server_error_unhandled": {
        "severity": "low",
        "title": "Unhandled server error (5xx) on a valid request",
        "description": "A well-formed, authenticated request returns a 5xx server error instead "
                       "of a handled response. This is a robustness defect (e.g. an endpoint that "
                       "errors for a freshly-provisioned account or an unseeded data path) and the "
                       "error page can leak internal implementation detail (stack traces, driver or "
                       "query errors).",
        "recommendation": "Handle the error path and return a proper status with a generic body; "
                          "add the missing empty-state/validation handling; ensure 5xx responses "
                          "never include stack traces or internal identifiers.",
        "cwe": ["CWE-755"], "owasp": ["OWASP A05:2021"],
    },
    "exposed_admin_panel": {
        "severity": "high",
        "title": "Administrative panel exposed to the internet",
        "description": "A server-management or administrative interface (e.g. Webmin/Virtualmin, "
                       "cPanel/WHM, Plesk, Portainer, Grafana, Kibana, Jenkins, phpMyAdmin) is "
                       "reachable directly on the origin. These panels grant privileged, often "
                       "root-level, control and are frequently not fronted by the CDN/WAF, so they "
                       "are directly exposed once the origin IP is known. They are high-value targets "
                       "for credential attacks and are a common entry point for known RCE CVEs.",
        "recommendation": "Restrict the panel to a VPN/IP allowlist or bind it to localhost and reach "
                          "it over an SSH tunnel; never expose it to the public internet. Enforce MFA, "
                          "strong unique credentials and, above all, keep the panel software fully "
                          "patched (Webmin/Virtualmin in particular has a history of critical CVEs).",
        "cwe": ["CWE-284"], "owasp": ["OWASP A05:2021"],
    },
    "imap_banner_disclosure": {
        "severity": "info",
        "title": "IMAP service banner discloses software/version",
        "description": "The IMAP greeting reveals the mail server software and version.",
        "recommendation": "Genericise the IMAP greeting banner where the mail server supports it.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "pop3_banner_disclosure": {
        "severity": "info",
        "title": "POP3 service banner discloses software/version",
        "description": "The POP3 greeting reveals the mail server software and version.",
        "recommendation": "Genericise the POP3 greeting banner where the mail server supports it.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "mail_cleartext_auth": {
        "severity": "low",
        "title": "Mail retrieval service offers no STARTTLS",
        "description": "A POP3/IMAP service offers no STLS/STARTTLS, so mailbox credentials "
                       "would be transmitted in cleartext.",
        "recommendation": "Require STLS/STARTTLS (or use the implicit-TLS ports) and disable "
                          "plaintext authentication.",
        "cwe": ["CWE-319"], "owasp": ["OWASP A02:2021"],
    },
    "dns_zone_transfer": {
        "severity": "high",
        "title": "DNS zone transfer (AXFR) allowed",
        "description": "The DNS server answers AXFR requests from arbitrary clients, disclosing "
                       "the full zone (every hostname and record) to an attacker.",
        "recommendation": "Restrict zone transfers to designated secondary name servers only "
                          "(`allow-transfer`).",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "dns_open_resolver": {
        "severity": "medium",
        "title": "DNS server is an open resolver",
        "description": "The DNS server performs recursion for arbitrary clients, so it can be "
                       "abused as an amplifier in DNS DDoS attacks.",
        "recommendation": "Disable recursion for external clients, or restrict it to known networks.",
        "cwe": ["CWE-406"], "owasp": ["OWASP A05:2021"],
    },
    # --- Tech stack ----------------------------------------------------------------
    "technology_stack": {
        "severity": "info",
        "title": "Technology stack identified",
        "description": "The application's frontend framework, build tool, backend and web server "
                       "were fingerprinted. Informational — used to drive accurate CVE matching.",
        "recommendation": "No action required; reduce version disclosure in banners/headers where practical.",
        "cwe": [], "owasp": [],
    },
    # --- Auth lifecycle ------------------------------------------------------------
    "missing_password_change": {
        "severity": "info",
        "title": "No password-change endpoint found",
        "description": "No authenticated password-change endpoint was discovered. This is a "
                       "usability/account-hygiene gap, not an exploitable vulnerability.",
        "recommendation": "Provide an authenticated change-password flow that requires the current password.",
        "cwe": ["CWE-620"], "owasp": ["OWASP A07:2021"],
    },
    "missing_password_reset": {
        "severity": "info",
        "title": "No password-reset flow found",
        "description": "No password-reset/forgot-password flow was discovered. Account-hygiene "
                       "gap rather than a direct vulnerability.",
        "recommendation": "Provide a secure, rate-limited password-reset flow with single-use, expiring tokens.",
        "cwe": ["CWE-640"], "owasp": ["OWASP A07:2021"],
    },
    "missing_logout": {
        "severity": "info",
        "title": "No server-side logout endpoint",
        "description": "No logout endpoint was found. For stateless (JWT/localStorage) auth, logout "
                       "is typically client-side, so this is usually expected.",
        "recommendation": "If sessions are server-side, provide a logout that invalidates the session/token.",
        "cwe": ["CWE-613"], "owasp": ["OWASP A07:2021"],
    },
    "weak_password_policy": {
        "severity": "low",
        "title": "Weak password policy",
        "description": "The signup/registration flow accepts weak passwords (e.g. no complexity or "
                       "a low minimum length), making credential-guessing easier.",
        "recommendation": "Enforce a modern password policy (length ≥ 12, block common/breached passwords).",
        "cwe": ["CWE-521"], "owasp": ["OWASP A07:2021"],
    },
    "weak_password": {"alias": "weak_password_policy"},
    "email_enumeration": {
        "severity": "low",
        "title": "Account/email enumeration",
        "description": "The application responds differently for existing vs non-existing accounts "
                       "(e.g. at signup or login), letting an attacker confirm which emails are registered.",
        "recommendation": "Return uniform, generic responses for existing and non-existing accounts.",
        "cwe": ["CWE-204"], "owasp": ["OWASP A07:2021"],
    },
    "email_enumeration_signup": {"alias": "email_enumeration"},
    "signup_no_email_verification": {
        "severity": "medium",
        "title": "Signup does not require email verification",
        "description": "Registration issues a usable session immediately and the account is active "
                       "without the user proving ownership of the email address. With open signup "
                       "this lets an attacker create anonymous accounts at scale, which amplifies "
                       "resource abuse (e.g. OTP/SMS or messaging quotas), spam, and account "
                       "enumeration, and undermines any email-based trust or recovery.",
        "recommendation": "Require email verification before the account is usable (or before any "
                          "privileged/outbound action), and expire unverified accounts. Gate signup "
                          "with CAPTCHA/rate limiting to deter automated registration.",
        "cwe": ["CWE-287"], "owasp": ["OWASP A07:2021"],
    },
    "weak_rate_limiting": {
        "severity": "low",
        "title": "Weak rate limiting on authentication",
        "description": "An authentication endpoint applies little or no rate limiting, easing "
                       "online password-guessing and credential-stuffing.",
        "recommendation": "Apply per-account and per-IP rate limiting with backoff/lockout on auth endpoints.",
        "cwe": ["CWE-307"], "owasp": ["OWASP A07:2021"],
    },
    "jwt_in_response_body": {
        "severity": "low",
        "title": "JWT returned in response body",
        "description": "The login response returns the JWT in the body (expected for token-based "
                       "SPAs). Only a concern if the token is also stored insecurely client-side.",
        "recommendation": "Prefer short-lived tokens; if feasible use HttpOnly cookies for session tokens.",
        "cwe": ["CWE-522"], "owasp": ["OWASP A02:2021"],
    },
    "jwt_long_expiry": {
        "severity": "low",
        "title": "JWT has a long expiry",
        "description": "Issued JWTs have a long lifetime, widening the window a stolen token stays valid.",
        "recommendation": "Shorten access-token lifetime and use refresh tokens with rotation.",
        "cwe": ["CWE-613"], "owasp": ["OWASP A07:2021"],
    },
    # --- Access control ------------------------------------------------------------
    "admin_endpoint_accessible": {
        "severity": "medium",
        "title": "Admin endpoint reachable without authorization",
        "description": "An administrative endpoint responded without proper authorization. Confirm "
                       "it returns real admin data and is not just an SPA shell/200.",
        "recommendation": "Enforce server-side authorization (RBAC) on every admin route.",
        "cwe": ["CWE-285"], "owasp": ["OWASP A01:2021"],
    },
    "missing_authentication": {
        "severity": "high",
        "title": "Sensitive endpoint lacks authentication",
        "description": "An endpoint returning sensitive data/functionality is reachable without authentication.",
        "recommendation": "Require authentication and authorization on all non-public endpoints.",
        "cwe": ["CWE-306"], "owasp": ["OWASP A01:2021"],
    },
    "privilege_escalation": {
        "severity": "high",
        "title": "Privilege escalation",
        "description": "A lower-privileged user can perform actions or access data reserved for higher roles.",
        "recommendation": "Enforce authorization checks server-side on every action and object.",
        "cwe": ["CWE-269"], "owasp": ["OWASP A01:2021"],
    },
    "team_data_exposure": {
        "severity": "low",
        "title": "Workspace/team data visible to member",
        "description": "A member can view workspace/team data. Expected for one's own workspace; "
                       "only a finding if it crosses tenant boundaries.",
        "recommendation": "Verify tenant isolation; a user must never read another tenant's data.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A01:2021"],
    },
    "settings_data_exposure": {
        "severity": "low",
        "title": "Settings data exposure",
        "description": "Settings/configuration data is returned to a user who may not need it.",
        "recommendation": "Return only the settings the authenticated principal is authorized to see.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A01:2021"],
    },
    "role_enumeration": {
        "severity": "info",
        "title": "Roles enumerable",
        "description": "Application responses disclose role names/structure.",
        "recommendation": "Avoid exposing internal role identifiers to unprivileged users.",
        "cwe": ["CWE-204"], "owasp": ["OWASP A01:2021"],
    },
    # --- Web / headers / injection -------------------------------------------------
    "ssrf_origin_ip_disclosure": {
        "severity": "high",
        "title": "SSRF discloses the origin server IP",
        "description": "A server-side request forgery lets the application fetch an attacker-chosen "
                       "URL, and the response/behaviour reveals the real origin IP behind the WAF/CDN.",
        "recommendation": "Validate and allow-list outbound URLs; block internal/metadata ranges; "
                          "do not reflect backend fetch results to the client.",
        "cwe": ["CWE-918"], "owasp": ["OWASP A10:2021"],
    },
    "ssrf": {"alias": "ssrf_origin_ip_disclosure"},
    "waf_bypass_origin_exposed": {
        "severity": "medium",
        "title": "WAF/CDN bypass — origin reachable directly",
        "description": "The origin server IP is reachable directly, bypassing the fronting WAF/CDN, "
                       "so WAF rules and rate limits can be skipped by targeting the origin.",
        "recommendation": "Restrict the origin firewall to accept traffic only from the WAF/CDN egress ranges.",
        "cwe": ["CWE-693"], "owasp": ["OWASP A05:2021"],
    },
    "inconsistent_security_headers": {
        "severity": "low",
        "title": "Inconsistent security headers",
        "description": "Security headers differ between the static frontend and the API (e.g. the CDN "
                       "strips headers the origin sets), weakening defense-in-depth on some responses.",
        "recommendation": "Apply a consistent security-header set across the CDN edge and the origin.",
        "cwe": ["CWE-693"], "owasp": ["OWASP A05:2021"],
    },
    "csp_weakness_absent": {
        "severity": "low",
        "title": "Content-Security-Policy missing or report-only",
        "description": "No enforcing Content-Security-Policy is present (missing or report-only), "
                       "reducing defense-in-depth against XSS/injection.",
        "recommendation": "Deploy an enforcing CSP; start restrictive and use report-uri to tune it.",
        "cwe": ["CWE-1021"], "owasp": ["OWASP A05:2021"],
    },
    "csp_weakness": {"alias": "csp_weakness_absent"},
    "framework_disclosure": {
        "severity": "low",
        "title": "Backend framework disclosed",
        "description": "Error responses or headers reveal the backend framework/version, aiding "
                       "version-specific attack selection.",
        "recommendation": "Return generic error pages; remove framework/version banners and headers.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "framework_error_disclosure": {"alias": "framework_disclosure"},
    "webhook_signature_not_configured": {
        "severity": "medium",
        "title": "Webhook accepts unsigned requests",
        "description": "A webhook endpoint processes requests without verifying a signature, so an "
                       "attacker can forge callbacks.",
        "recommendation": "Verify an HMAC signature on every webhook request and reject unsigned ones.",
        "cwe": ["CWE-345"], "owasp": ["OWASP A08:2021"],
    },
    "webhook_accepts_unsigned": {"alias": "webhook_signature_not_configured"},
    "pii_exposure": {
        "severity": "medium",
        "title": "Exposure of personal data (PII)",
        "description": "The application exposes personal/sensitive data to a principal that should not receive it.",
        "recommendation": "Return only the fields the principal is authorized to see; mask/omit sensitive data.",
        "cwe": ["CWE-359"], "owasp": ["OWASP A01:2021"],
    },
    "dom_xss": {
        "severity": "medium",
        "title": "Potential DOM-based cross-site scripting",
        "description": "A client-side sink appears to use attacker-influenced input. Confirm real "
                       "script execution before treating as high (framework sinks over-match).",
        "recommendation": "Avoid dangerous DOM sinks; encode/validate untrusted input; use Trusted Types + CSP.",
        "cwe": ["CWE-79"], "owasp": ["OWASP A03:2021"],
    },
    "csrf": {
        "severity": "low",
        "title": "Potential cross-site request forgery",
        "description": "A state-changing request may lack CSRF protection. Not applicable when the "
                       "endpoint authenticates with bearer tokens (no ambient cookies).",
        "recommendation": "Use anti-CSRF tokens or SameSite cookies for cookie-authenticated, state-changing requests.",
        "cwe": ["CWE-352"], "owasp": ["OWASP A01:2021"],
    },
}


def _title_case_token(tok: str) -> str:
    low = tok.lower()
    if low in _ACRONYMS:
        return low.upper()
    return tok[:1].upper() + tok[1:] if tok else tok


def deslug(s: str) -> str:
    """'smtp_user_enumeration' -> 'SMTP user enumeration' (first word cased, acronyms upper)."""
    words = re.split(r"[_\-\s]+", str(s or "").strip())
    words = [w for w in words if w]
    if not words:
        return ""
    out = []
    for i, w in enumerate(words):
        low = w.lower()
        if low in _ACRONYMS:
            out.append(low.upper())
        elif i == 0:
            out.append(w[:1].upper() + w[1:])
        else:
            out.append(low)
    return " ".join(out)


def strip_tool_prefix(title: str) -> str:
    """Drop a leading 'tool_id: ' prefix and a trailing ' at <url>' / ' (param x)' tail."""
    t = str(title or "").strip()
    m = re.match(r"^([a-z0-9_]+):\s*(.+)$", t)
    if m and m.group(1) in _TOOL_PREFIXES:
        t = m.group(2).strip()
    return t


_NO_ISSUE_RE = re.compile(r"^\s*(?:[a-z0-9_]+:\s*)?no\b.*\b(?:detected|found|issues?)\b", re.I)


def finding_type(title: str, detail: dict | None) -> str:
    """Best-effort finding-type key from observation detail or a tool-prefixed title.

    The type is read from the observation detail first (class/category/type). Only when
    that is absent do we parse a 'tool_id: <type> at …' title — and ONLY when the token
    after the prefix is a real type slug (immediately followed by ' at ', ' (' or the end),
    so prose like 'no issue detected at …' is NOT mistaken for a type called 'no'."""
    d = detail or {}
    for k in ("class", "category", "type"):
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    t = str(title or "").strip()
    m = re.match(r"^([a-z0-9_]+):\s*([a-z0-9_]+)(?=\s+at\s|\s*\(|\s*$)", t)
    if m and m.group(1) in _TOOL_PREFIXES:
        return m.group(2)
    return ""


def _resolve(ftype: str) -> dict | None:
    entry = CATALOG.get(ftype)
    if entry and "alias" in entry:
        entry = CATALOG.get(entry["alias"])
    return entry


def entry_for(ftype: str) -> dict | None:
    """Catalog entry for a type (following aliases), or None."""
    return _resolve(ftype)


def default_severity(ftype: str) -> str | None:
    e = _resolve(ftype)
    return e.get("severity") if e else None


def human_title(ftype: str, raw_title: str = "") -> str:
    """Clear title for a finding type: catalog title, else a de-slugged type, else the
    tool-prefix-stripped raw title. 'no issue detected' placeholders → 'No issues detected'."""
    e = _resolve(ftype)
    if e and e.get("title"):
        return e["title"]
    if _NO_ISSUE_RE.match(str(raw_title or "")):
        return "No issues detected"
    if ftype:
        ds = deslug(ftype)
        if ds:
            return ds
    return strip_tool_prefix(raw_title) or raw_title


def lookup(title: str, detail: dict | None) -> tuple[str, dict | None]:
    """(finding_type, catalog_entry_or_None) for a finding."""
    ftype = finding_type(title, detail)
    return ftype, _resolve(ftype)


# Coverage noise that is NOT a real finding and should not appear in the findings list or
# report (the ledger already records that the tool ran):
#   * a probe's "nothing found" placeholder — 'tool_id: no <…> detected [at url]'
#   * the normalizer's generic fallback record — 'tool_id output' (raw stdout, no parse)
_PLACEHOLDER_RE = re.compile(r":\s*no\b[^:]*\bdetected\b", re.I)
_GENERIC_OUTPUT_RE = re.compile(r"^[a-z0-9_]+ output$", re.I)


def is_noise_placeholder(title: str, detail: dict | None) -> bool:
    """True for a coverage-noise record (not a real finding). Precise: it must have NO
    catalog/real type AND match a noise pattern, so genuine findings whose title contains
    'found'/'no'/'output' (e.g. 'No password-change endpoint found') are kept."""
    d = detail or {}
    if d.get("confirmed") is True:
        return False
    if finding_type(title, d):
        return False
    t = str(title or "")
    return bool(_PLACEHOLDER_RE.search(t) or _GENERIC_OUTPUT_RE.match(t.strip()))
