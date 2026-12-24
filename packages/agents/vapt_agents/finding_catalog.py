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
    # webvuln probes (JSON-finding normalizer prepends "<tool>: <type> at <url>")
    "rest_bola_probe", "mass_assign_probe", "jwt_forge_probe", "api_exposure_probe",
    "sensitive_file_probe", "auth_takeover_probe", "domxss_verify_probe",
    "nosql_body_probe", "url_fetch_probe", "yaml_deser_probe", "xxe_probe",
    "stored_xss_verify_probe", "dep_audit_probe", "bfla_write_probe",
    "header_auth_probe", "impact_probe", "authz_idor_probe", "mass_update_probe", "sqli_extract_probe", "ssti_wizard_probe",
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

    # --- REST / API authorization (rest_bola_probe) --------------------------------
    "bola_collection": {
        "severity": "high",
        "title": "Broken object-level authorization — collection readable by any user",
        "description": "A REST collection endpoint returns every record to any authenticated (or "
                       "unauthenticated) caller, instead of only the rows the caller owns. This is the "
                       "OWASP API1 “BOLA” class and typically exposes other users' data wholesale.",
        "recommendation": "Enforce per-object ownership on every read: scope collection queries to the "
                          "authenticated principal and return 403/empty for records they do not own.",
        "cwe": ["CWE-639", "CWE-285"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },
    "bola_object": {
        "severity": "high",
        "title": "Broken object-level authorization — another user's record accessible (IDOR)",
        "description": "An object endpoint returns a record belonging to a different user when its "
                       "identifier is changed, with no ownership check (insecure direct object reference).",
        "recommendation": "Verify the authenticated principal owns (or is explicitly authorized for) the "
                          "requested object id on every request; do not rely on unguessable ids.",
        "cwe": ["CWE-639"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },
    "bola_write": {
        "severity": "critical",
        "title": "Broken object-level authorization — another user's record modifiable",
        "description": "A write endpoint lets a caller modify a record owned by a different user by "
                       "changing its identifier, with no ownership enforcement.",
        "recommendation": "Enforce object ownership on every write (PUT/PATCH/POST) and reject updates "
                          "to objects the authenticated principal does not own.",
        "cwe": ["CWE-639", "CWE-285"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },
    "bola_delete": {
        "severity": "critical",
        "title": "Broken object-level authorization — another user's record deletable",
        "description": "A delete endpoint removes a record owned by a different user when its identifier "
                       "is changed, with no ownership check — a destructive IDOR.",
        "recommendation": "Enforce object ownership on DELETE and reject deletion of objects the "
                          "authenticated principal does not own.",
        "cwe": ["CWE-639"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },
    "unauth_data_exposure": {
        "severity": "high",
        "title": "Sensitive data exposed without authentication",
        "description": "An endpoint returns records containing sensitive fields (e.g. emails, tokens, "
                       "account references) to callers with no authentication at all.",
        "recommendation": "Require authentication and authorization before returning any sensitive "
                          "record; remove sensitive fields from anonymous responses.",
        "cwe": ["CWE-200", "CWE-306"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },

    # --- Mass assignment / object property auth (mass_assign_probe) -----------------
    "mass_assignment": {
        "severity": "critical",
        "title": "Mass assignment — privileged field accepted (privilege escalation)",
        "description": "The API binds request body fields directly to the data model, so a client can "
                       "set a field it should not control (e.g. role/isAdmin) and escalate privileges.",
        "recommendation": "Bind only an explicit allow-list of client-settable fields; never trust "
                          "client-supplied privileged attributes (role, isAdmin, owner, price).",
        "cwe": ["CWE-915"], "owasp": ["OWASP API3:2023", "OWASP A08:2021"],
    },
    "trusted_auth_header": {
        "severity": "high",
        "title": "Trusted identity/role request header — authorization bypass",
        "description": "The application derives the authenticated identity or role from a "
                       "client-controlled request header (e.g. X-UserId, X-Remote-User, X-Role) "
                       "instead of from the session/token, so an attacker can set or change that "
                       "header to impersonate another user or elevate privilege.",
        "recommendation": "Never derive identity or authorization from client-supplied headers. "
                          "Establish the principal from the authenticated session/token server-side, "
                          "and strip inbound X-User*/X-Role/X-Remote-User headers at the edge proxy.",
        "cwe": ["CWE-290", "CWE-639"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },
    "bfla_cross_user_write": {
        "severity": "critical",
        "title": "Broken object-level authorization — cross-user write (account takeover)",
        "description": "A write endpoint authenticates the caller but does not check that the target "
                       "object belongs to them, so one authenticated user can modify another user's "
                       "object — for example change another account's password and take it over.",
        "recommendation": "Enforce an ownership check on every object write: the authenticated "
                          "principal must own (or be explicitly authorized for) the object identified "
                          "in the path/body. Do not derive the target identity from client input.",
        "cwe": ["CWE-639"], "owasp": ["OWASP API1:2023", "OWASP A01:2021"],
    },

    # --- Authentication (auth_bypass_probe / auth_takeover_probe) -------------------
    "auth_bypass": {
        "severity": "critical",
        "title": "Authentication bypass",
        "description": "Authentication can be bypassed, letting a caller obtain an authenticated session "
                       "or access protected functionality without valid credentials.",
        "recommendation": "Enforce authentication server-side on every protected route; parameterize "
                          "login queries and reject tautology/injection inputs.",
        "cwe": ["CWE-287"], "owasp": ["OWASP A07:2021"],
    },
    "sqli_auth_bypass": {
        "severity": "critical",
        "title": "SQL injection authentication bypass",
        "description": "A SQL injection tautology in the login query returns a valid session/JWT without "
                       "correct credentials — the login SQL concatenates user input unescaped.",
        "recommendation": "Use parameterized queries for authentication; never build the login query by "
                          "string concatenation. Add WAF/rate-limiting as defense in depth.",
        "cwe": ["CWE-89", "CWE-287"], "owasp": ["OWASP A03:2021", "OWASP A07:2021"],
    },
    "sql_injection": {
        "severity": "critical",
        "title": "SQL injection (data exfiltration)",
        "description": "User input is concatenated into a SQL query, letting an attacker read arbitrary "
                       "database contents — here the database error channel (error-based injection) was "
                       "used to exfiltrate stored credentials, which were then reused to authenticate.",
        "recommendation": "Use parameterized queries / prepared statements everywhere; never concatenate "
                          "user input into SQL. Disable detailed DB error output in production, and store "
                          "credentials only as salted hashes.",
        "cwe": ["CWE-89"], "owasp": ["OWASP A03:2021"],
    },
    # vapt-web-probe emits technique-specific SQLi classes; alias them to the
    # generic SQL-injection entry so they get a clean title/CVSS/remediation.
    "sqli_boolean": {"alias": "sql_injection"},
    "sqli_error":   {"alias": "sql_injection"},
    "sqli_time":    {"alias": "sql_injection"},
    # The probe's OS-command-injection class is `cmd_injection`; the catalog key
    # is `command_injection`. Alias so the finding resolves instead of falling back
    # to a de-slugged title with no CVSS/remediation.
    "cmd_injection": {"alias": "command_injection"},
    "reflected_xss": {
        "severity": "high",
        "title": "Reflected cross-site scripting (XSS)",
        "description": "User input is reflected into the HTML response without contextual "
                       "output-encoding, so an attacker-crafted link executes script in the "
                       "victim's session (cookie theft, action-on-behalf, UI redress).",
        "recommendation": "Context-encode all user input on output (HTML/attr/JS/URL), set a "
                          "restrictive Content-Security-Policy, and prefer framework auto-escaping.",
        "cwe": ["CWE-79"], "owasp": ["OWASP A03:2021"],
    },
    "xss_reflected": {"alias": "reflected_xss"},
    "password_change_without_current": {
        "severity": "high",
        "title": "Password change without current password (account takeover)",
        "description": "The change-password endpoint does not require the current password, so anyone "
                       "with a session (or a CSRF foothold) can set a new password and take over the account.",
        "recommendation": "Require and verify the current password (or a re-authentication step) before "
                          "accepting a password change.",
        "cwe": ["CWE-620", "CWE-640"], "owasp": ["OWASP A07:2021"],
    },

    # --- JWT / token (jwt_forge_probe) ---------------------------------------------
    "jwt_signature_not_verified": {
        "severity": "critical",
        "title": "JWT signature not verified (forged token accepted)",
        "description": "The server accepts a JWT whose signature it does not verify (e.g. the "
                       "“alg:none” algorithm or an unchecked signature), so any attacker can forge a "
                       "token for any user, including an administrator.",
        "recommendation": "Verify the JWT signature with a fixed server-side algorithm and key; reject "
                          "“none” and any algorithm the server did not issue.",
        "cwe": ["CWE-347"], "owasp": ["OWASP A02:2021", "OWASP A07:2021"],
    },

    # --- API information exposure (api_exposure_probe) ------------------------------
    "config_disclosure": {
        "severity": "high",
        "title": "Application configuration disclosed",
        "description": "An endpoint returns the application's configuration (feature flags, internal "
                       "settings, sometimes secrets) to an unauthorized caller.",
        "recommendation": "Restrict configuration endpoints to administrators; never expose secrets or "
                          "internal settings to anonymous/low-privilege callers.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "version_disclosure": {
        "severity": "low",
        "title": "Software version disclosed",
        "description": "An endpoint discloses the exact application/framework version, which helps an "
                       "attacker match known CVEs to the target.",
        "recommendation": "Suppress precise version strings in responses where they are not required.",
        "cwe": ["CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    "cors_misconfiguration": {
        # Floor is LOW: a wildcard `Access-Control-Allow-Origin: *` WITHOUT
        # `Access-Control-Allow-Credentials: true` cannot read authenticated
        # responses (browsers refuse credentials with a wildcard), so it is a
        # low-severity hardening gap. The probe already calibrates higher —
        # medium when it reflects an arbitrary Origin, high when it does so WITH
        # credentials — and those stay above this floor. A medium floor here was
        # over-rating the common, low-risk wildcard-only case.
        "severity": "low",
        "title": "CORS misconfiguration (overly permissive)",
        "description": "The CORS policy reflects arbitrary origins or uses a wildcard, which (especially "
                       "with credentials allowed) lets a malicious site read authenticated responses.",
        "recommendation": "Allow only an explicit list of trusted origins; never reflect the Origin "
                          "header with Access-Control-Allow-Credentials: true.",
        "cwe": ["CWE-942"], "owasp": ["OWASP A05:2021"],
    },
    "captcha_answer_disclosure": {
        "severity": "medium",
        "title": "CAPTCHA answer disclosed in response",
        "description": "The server returns the CAPTCHA's expected answer in its response, defeating the "
                       "CAPTCHA entirely and enabling automation of the protected action.",
        "recommendation": "Keep the CAPTCHA answer server-side only; verify it server-side and never "
                          "include it in any response body.",
        "cwe": ["CWE-200", "CWE-804"], "owasp": ["OWASP A04:2021"],
    },

    # --- File exposure / traversal (sensitive_file_probe) --------------------------
    "sensitive_file_exposure": {
        "severity": "high",
        "title": "Sensitive file exposed",
        "description": "A sensitive file (backup, key store, credentials, internal document) is "
                       "retrievable over HTTP without authorization.",
        "recommendation": "Remove sensitive files from the web root; require authorization and return "
                          "404/403 for them; audit static-file serving.",
        "cwe": ["CWE-538", "CWE-200"], "owasp": ["OWASP A05:2021"],
    },
    # --- Software composition / vulnerable dependencies (dep_audit_probe) ----------
    "vulnerable_dependency": {
        "severity": "high",
        "title": "Dependency with known vulnerabilities",
        "description": "A third-party dependency is pinned to a version with published security "
                       "advisories (matched against the OSV.dev database). Known-vulnerable "
                       "components are directly exploitable when the affected code path is reachable.",
        "recommendation": "Upgrade the dependency to a fixed release; adopt automated dependency "
                          "scanning (e.g. Dependabot/Renovate + an SCA gate) in CI.",
        "cwe": ["CWE-1035", "CWE-937"], "owasp": ["OWASP A06:2021"],
    },
    "dependency_manifest_exposed": {
        "severity": "low",
        "title": "Dependency manifest exposed",
        "description": "A dependency manifest (package-lock.json, requirements.txt, composer.lock, "
                       "…) is retrievable over HTTP, disclosing the exact component versions in use "
                       "and handing an attacker a ready map of known-vulnerable dependencies.",
        "recommendation": "Do not serve dependency manifests or their backups from the web root; "
                          "return 404/403 and audit static-file serving.",
        "cwe": ["CWE-538", "CWE-200"], "owasp": ["OWASP A05:2021", "OWASP A06:2021"],
    },
    "path_traversal_nullbyte": {
        "severity": "high",
        "title": "Path traversal via null-byte / double-extension bypass",
        "description": "A file-serving route can be tricked into returning an unintended file using a "
                       "null-byte or appended-extension trick that bypasses its extension filter.",
        "recommendation": "Canonicalize and validate requested paths against an allow-list; reject "
                          "null bytes and traversal sequences; serve only from a fixed directory.",
        "cwe": ["CWE-22"], "owasp": ["OWASP A01:2021", "OWASP A03:2021"],
    },
    "directory_listing": {
        "severity": "medium",
        "title": "Directory listing enabled",
        "description": "A directory with no index file returns an auto-generated listing, exposing the "
                       "names of files that were not meant to be enumerated.",
        "recommendation": "Disable directory auto-indexing on the web server and require an explicit "
                          "index for directories that should be browsable.",
        "cwe": ["CWE-548"], "owasp": ["OWASP A05:2021"],
    },

    # --- Server-side request / file fetch (url_fetch_probe / ssrf_probe) -----------
    "lfi": {
        "severity": "critical",
        "title": "Local file inclusion via server-side URL fetch (file://)",
        "description": "A server-side URL-fetch field accepts a file:// URL and returns local file "
                       "contents (e.g. /etc/passwd), disclosing arbitrary files on the host.",
        "recommendation": "Allow only http(s) and an explicit host allow-list for server-side fetches; "
                          "reject file://, gopher:// and internal addresses.",
        "cwe": ["CWE-98", "CWE-73"], "owasp": ["OWASP A10:2021", "OWASP A03:2021"],
    },
    "lfi_file_scheme": {"alias": "lfi"},
    "ssti": {
        "severity": "critical",
        "title": "Server-side template injection (SSTI)",
        "description": "User input is embedded into a server-side template that is then rendered, "
                       "so template expressions supplied by the client are evaluated — leaking "
                       "application secrets/context and, in most engines, escalating to arbitrary "
                       "code execution on the server.",
        "recommendation": "Never build templates from user input. Render fixed templates and pass "
                          "user data only as bound context variables; sandbox the template engine "
                          "and disable dangerous globals.",
        "cwe": ["CWE-1336", "CWE-94"], "owasp": ["OWASP A03:2021"],
    },
    "command_injection": {
        "severity": "critical",
        "title": "OS command injection",
        "description": "User input reaches an OS shell command without neutralization, letting an "
                       "attacker run arbitrary commands on the host.",
        "recommendation": "Avoid invoking a shell with user input; use parameterized process APIs "
                          "with an argument vector, and validate against a strict allow-list.",
        "cwe": ["CWE-78"], "owasp": ["OWASP A03:2021"],
    },
    "ssrf_lfi_surface": {
        "severity": "medium",
        "title": "Server-side URL fetch without scheme/host validation (SSRF/LFI surface)",
        "description": "A field is fetched server-side and accepts dangerous values that a bogus scheme "
                       "is rejected for, indicating missing validation — an SSRF/LFI surface pending OOB proof.",
        "recommendation": "Validate the scheme and resolved host of any server-fetched URL against an "
                          "allow-list; block internal/loopback addresses and non-http schemes.",
        "cwe": ["CWE-918"], "owasp": ["OWASP A10:2021"],
    },
    "nosql_injection": {
        "severity": "critical",
        "title": "NoSQL injection",
        "description": "A request field accepts NoSQL query operators (e.g. {\"$ne\": …}) that reach the "
                       "database, letting an attacker alter query logic to read or modify data in bulk.",
        "recommendation": "Reject object/operator values where a scalar is expected; cast and validate "
                          "types server-side; use a strict query builder.",
        "cwe": ["CWE-943"], "owasp": ["OWASP A03:2021"],
    },

    # --- Error handling (api_audit_probe) ------------------------------------------
    "server_error_unhandled": {
        "severity": "low",
        "title": "Unhandled server error (stack trace / 500)",
        "description": "An endpoint returns an unhandled 500 error, sometimes leaking a stack trace or "
                       "internal details, and indicating missing input handling.",
        "recommendation": "Handle errors gracefully, return generic error responses, and suppress stack "
                          "traces/internal details in production.",
        "cwe": ["CWE-209", "CWE-755"], "owasp": ["OWASP A05:2021"],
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
        # Name the specific component for a vulnerable dependency, so each finding
        # reads "Vulnerable dependency: adm-zip 0.5.16" instead of a generic title.
        if ftype == "vulnerable_dependency":
            m = re.search(r"\(param\s+([^)]+)\)", str(raw_title or ""))
            if m:
                pkg = m.group(1).strip().replace("@", " ")
                return f"Vulnerable dependency: {pkg}"
        return e["title"]
    if _NO_ISSUE_RE.match(str(raw_title or "")):
        return "No issues detected"
    if ftype:
        ds = deslug(ftype)
        if ds:
            return ds
    return strip_tool_prefix(raw_title) or raw_title


# Per-type CVSS v3.1 (base score + vector) and concrete reproduce steps. Kept in a
# dedicated map so catalog entries stay compact; the report merges these into the
# entry. `reproduce` steps use the `{url}` placeholder, filled with the finding's
# real affected URL at render time, so each step names the exact method + path +
# payload instead of a vague "send a request with a modified payload".
_TYPE_CVSS_REPRO: dict[str, dict] = {
    "auth_bypass": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Send a POST request to {url} with a SQL-injection payload in the "
            "identity field, e.g. JSON body {\"email\": \"' OR 1=1--\", \"password\": \"x\"}.",
            "Observe an HTTP 200 response carrying a valid session / authentication "
            "token — authentication was bypassed without valid credentials.",
        ],
    },
    "sqli_auth_bypass": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Send a POST request to {url} with a SQL-injection payload in the login "
            "field, e.g. JSON body {\"email\": \"' OR 1=1--\", \"password\": \"x\"}.",
            "Observe an HTTP 200 with a valid authentication token returned.",
        ],
    },
    "mass_assignment": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Send a POST request to {url} with an extra privileged field the UI never "
            "exposes, e.g. JSON body {\"email\": \"attacker@test.local\", "
            "\"password\": \"Passw0rd!\", \"role\": \"admin\"}.",
            "Verify the returned user record shows role=admin — the server accepted the "
            "attacker-controlled field.",
            "Log in as that account and confirm it has administrative access.",
        ],
    },
    "sql_injection": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Inject an error-based payload into {param}, e.g. "
            "`' AND extractvalue(1,concat(0x7e,(SELECT password FROM admins LIMIT 1)))-- -`.",
            "Read the leaked value from the database error in the response "
            "(\"XPATH syntax error: '~<data>'\").",
            "Repeat to recover the username, then reuse the recovered credentials to "
            "log in to the privileged area and read the protected content.",
        ],
    },
    "reflected_xss": {
        "cvss": 6.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "reproduce": [
            "Request the URL with a script payload in {param}, e.g. "
            "`?{param}=<script>alert(document.domain)</script>` (or an `<img src=x onerror=...>` "
            "variant for attribute/HTML contexts).",
            "Observe the payload reflected UNENCODED in the HTML response and executed by the browser.",
            "Deliver the crafted link to a victim to run script in their authenticated session.",
        ],
    },
    "ssti": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Submit a template expression in {param}, e.g. `{{7*7}}` and confirm the "
            "response contains `49` (the expression was evaluated server-side).",
            "Escalate to read application context/secrets, e.g. `{{config}}` / `{{flag}}`, "
            "or to code execution: "
            "`{{ cycler.__init__.__globals__.os.popen('id').read() }}` (Jinja2).",
            "Capture the returned secret/command output as proof.",
        ],
    },
    "command_injection": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Append a shell metacharacter + command to {param}, e.g. `127.0.0.1;id` or "
            "`$(cat /flag)`.",
            "Confirm the command output (e.g. uid=, or the flag contents) appears in the "
            "response — the input reached an OS shell.",
        ],
    },
    "trusted_auth_header": {
        "cvss": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "reproduce": [
            "Send a baseline request to {url} with no special headers and note the "
            "response (often a redirect to login, 401/403, or your own data).",
            "Replay the request adding an identity header, e.g. `X-UserId: 1` (also try "
            "X-Remote-User, X-User, X-Role: admin).",
            "Observe the app treats the header as the authenticated identity/role — it "
            "returns another user's data, grants access without a session, or echoes an "
            "identity error that tracks the supplied value.",
            "Change the header value to enumerate other principals / reach privileged data.",
        ],
    },
    "bfla_cross_user_write": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Register two accounts you control, A and B, and log in as A to obtain A's "
            "token/session.",
            "As A, send the write to B's object — e.g. PUT {url} with B's identifier in "
            "the path and body {\"password\": \"AttackerPick1!\"} — using A's token.",
            "Observe the write is accepted (HTTP 2xx) even though the object belongs to B.",
            "Confirm takeover: log in as B with the attacker-chosen password and succeed "
            "— A changed B's credentials with no ownership check.",
        ],
    },
    "bola_write": {
        "cvss": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "reproduce": [
            "Authenticate as a low-privilege user (user A).",
            "Send a PUT request to {url} — an object owned by a DIFFERENT user — with a "
            "modified JSON body, e.g. {\"quantity\": 99}.",
            "Observe an HTTP 200 and confirm the change persisted on the other user's "
            "object: object-level write authorization is not enforced.",
        ],
    },
    "bola_delete": {
        "cvss": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:H",
        "reproduce": [
            "Authenticate as a low-privilege user.",
            "Send a DELETE request to {url} — an object owned by another user.",
            "Observe an HTTP 2xx and confirm the other user's object was removed.",
        ],
    },
    "bola_object": {
        "cvss": 7.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Authenticate as a low-privilege user.",
            "Send a GET request to {url} — an object you do NOT own.",
            "Observe an HTTP 200 returning the other user's record: object-level read "
            "authorization is not enforced.",
        ],
    },
    "bola_collection": {
        "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Authenticate as a low-privilege user.",
            "Send a GET request to {url}.",
            "Observe the full collection (every user's records) returned instead of only "
            "your own.",
        ],
    },
    "unauth_data_exposure": {
        "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Send an UNAUTHENTICATED GET request to {url} (no Authorization header).",
            "Observe sensitive records returned in the response without any authentication.",
        ],
    },
    "nosql_injection": {
        "cvss": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "reproduce": [
            "Authenticate as a low-privilege user.",
            "Send a PATCH request to {url} with a NoSQL operator as the selector, e.g. "
            "JSON body {\"id\": {\"$ne\": -1}, \"message\": \"x\"}.",
            "Observe the response report many affected documents (e.g. {\"modified\": 29}) "
            "— the operator matched every record instead of one.",
        ],
    },
    "jwt_signature_not_verified": {
        "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "reproduce": [
            "Take a valid JWT and re-encode its header with \"alg\":\"none\", dropping the "
            "signature segment (token ends with a trailing dot).",
            "Send a request to {url} with header Authorization: Bearer <unsigned-token>.",
            "Observe an HTTP 200 while a token with a tampered HS256 signature is rejected "
            "(401): the server accepts unsigned tokens — signature verification is skipped.",
        ],
    },
    "config_disclosure": {
        "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Send an unauthenticated GET request to {url}.",
            "Observe the full application configuration returned in the response body.",
        ],
    },
    "captcha_answer_disclosure": {
        "cvss": 5.3, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "reproduce": [
            "Send a GET request to {url}.",
            "Observe the response includes both the CAPTCHA challenge and its expected "
            "answer, defeating the control.",
        ],
    },
    "sensitive_file_exposure": {
        "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Send a GET request to {url}.",
            "Observe the sensitive file's contents returned (HTTP 200) without "
            "authentication.",
        ],
    },
    "path_traversal_nullbyte": {
        "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "reproduce": [
            "Send a GET request to {url} — a poison-null-byte / double-extension variant "
            "of a filtered path.",
            "Observe the unintended backup/source file returned, bypassing the server's "
            "extension filter.",
        ],
    },
    "password_change_without_current": {
        "cvss": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "reproduce": [
            "Authenticate as a user.",
            "Send a request to {url} supplying ONLY a new password (omit the current "
            "password), e.g. ?new=NewPass123&repeat=NewPass123.",
            "Observe the password changes successfully and log in with the new password — "
            "no proof of the current password was required.",
        ],
    },
    "vulnerable_dependency": {
        "cvss": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        "reproduce": [
            "Retrieve the application's dependency manifest (see {url}).",
            "Match each pinned component version against the OSV.dev / NVD advisory "
            "databases.",
            "Confirm the listed version falls within a published advisory's affected range.",
        ],
    },
    "directory_listing": {
        "cvss": 5.3, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "reproduce": [
            "Send a GET request to {url}.",
            "Observe an auto-generated index listing the directory's files.",
        ],
    },
}


def cvss_repro(ftype: str) -> dict:
    """CVSS (score + vector) and concrete reproduce steps for a finding type, or {}.
    Follows a one-level catalog alias (e.g. sqli_boolean -> sql_injection) so the
    technique-specific probe classes inherit the generic type's CVSS/repro."""
    direct = _TYPE_CVSS_REPRO.get(ftype or "", {})
    if direct:
        return direct
    entry = CATALOG.get(ftype or "")
    if isinstance(entry, dict) and "alias" in entry:
        return _TYPE_CVSS_REPRO.get(entry["alias"], {})
    return {}


# Per-type proof-of-concept HTTP request: the exact method/body/headers to send
# against the finding's URL so the report shows a copy-pastable request. The path
# comes from the finding itself. `headers` placeholders (<token>) are filled by
# the tester. Framework-agnostic; no app-specific paths.
_TYPE_POC: dict[str, dict] = {
    "auth_bypass": {"method": "POST", "content_type": "application/json",
                    "body": '{"email": "\' OR 1=1--", "password": "x"}'},
    "sqli_auth_bypass": {"method": "POST", "content_type": "application/json",
                         "body": '{"email": "\' OR 1=1--", "password": "x"}'},
    "mass_assignment": {"method": "POST", "content_type": "application/json",
                        "body": '{"email": "attacker@test.local", "password": "Passw0rd!", "role": "admin"}'},
    "trusted_auth_header": {"method": "GET",
                            "headers": ["X-UserId: 1", "X-Remote-User: admin", "X-Role: admin"]},
    "sql_injection": {"method": "GET",
                      "body": "param=' AND extractvalue(1,concat(0x7e,(SELECT password FROM admins LIMIT 1)))-- -"},
    "ssti": {"method": "GET", "body": "param={{7*7}} then {{config}} / "
             "{{cycler.__init__.__globals__.os.popen('id').read()}}"},
    "command_injection": {"method": "GET", "body": "param=127.0.0.1;id"},
    "bfla_cross_user_write": {"method": "PUT", "content_type": "application/json",
                              "body": '{"password": "AttackerPick1!"}',
                              "headers": ["Authorization: Bearer <attacker-user-A-token>"]},
    "bola_write": {"method": "PUT", "content_type": "application/json",
                   "body": '{"quantity": 99}',
                   "headers": ["Authorization: Bearer <low-privilege-user-token>"]},
    "bola_delete": {"method": "DELETE",
                    "headers": ["Authorization: Bearer <low-privilege-user-token>"]},
    "bola_object": {"method": "GET",
                    "headers": ["Authorization: Bearer <low-privilege-user-token>"]},
    "bola_collection": {"method": "GET",
                        "headers": ["Authorization: Bearer <low-privilege-user-token>"]},
    "unauth_data_exposure": {"method": "GET"},
    "nosql_injection": {"method": "PATCH", "content_type": "application/json",
                        "body": '{"id": {"$ne": -1}, "message": "x"}',
                        "headers": ["Authorization: Bearer <user-token>"]},
    "jwt_signature_not_verified": {"method": "GET",
                                   "headers": ["Authorization: Bearer <forged-alg-none-token>"]},
    "config_disclosure": {"method": "GET"},
    "captcha_answer_disclosure": {"method": "GET"},
    "sensitive_file_exposure": {"method": "GET"},
    "path_traversal_nullbyte": {"method": "GET"},
    "directory_listing": {"method": "GET"},
    "password_change_without_current": {"method": "GET",
                                        "query": "new=NewPass123&repeat=NewPass123",
                                        "headers": ["Authorization: Bearer <user-token>"]},
    "cors_misconfiguration": {"method": "GET", "headers": ["Origin: https://evil.example"]},
    "vulnerable_dependency": {"method": "GET"},
}


def poc_for(ftype: str) -> dict:
    """Proof-of-concept HTTP request spec for a finding type, or {}."""
    return _TYPE_POC.get(ftype or "", {})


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
