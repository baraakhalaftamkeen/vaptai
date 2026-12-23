"""Authenticated-scanning helper: POST credentials to a discovered login form and
return the resulting session cookie string ("name=value; name2=value2").

The webvuln phase caches that cookie once per run (via `web_credentials.set_web_cookie`)
so every subsequent tool (katana / arjun / nuclei / feroxbuster / sqli_detect / wapiti
re-runs) reuses it instead of re-posting the password. Credentials themselves live only
in Redis under the short-TTL slot; the cookie is derived state and treated the same way
(TTL, never persisted to SQL / outbox / checkpoint / ledger).

Fail-safe design — EVERY failure path returns None so an authentication issue degrades
the scan to UNAUTHENTICATED (same thing it did before) rather than crashing the graph:
  * login URL is not resolvable / off-scope
  * network error, redirect loop, timeout
  * server returns no session cookie (e.g. token-based auth, 2FA, CAPTCHA)
  * credentials are wrong (login form re-displayed, no new cookie set)

Nothing in the auth response is written to logs or the ledger — only "we did/didn't
obtain a cookie" is auditable upstream.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

# Common names of the username/password form fields, in preference order. The login
# helper probes GET /login first, parses any form with a password input, and uses the
# detected names; this list is the fallback when the form can't be parsed.
_USER_FIELD_HINTS = ("username", "user", "email", "login", "u", "name")
_PASS_FIELD_HINTS = ("password", "pass", "pwd", "p")

# OTP / 2FA detection patterns
_OTP_FIELD_NAMES = frozenset({
    "otp", "totp", "code", "token", "verification_code", "verify_code",
    "mfa_code", "2fa_code", "auth_code", "one_time_password", "passcode",
    "twofa", "two_factor", "mfa", "otp_code", "security_code",
})
_OTP_PAGE_RE = re.compile(
    r"(?:enter|type|input|provide|submit).{0,30}"
    r"(?:verification|otp|one.?time|2fa|two.?factor|mfa|security)\s*code"
    r"|(?:verification|otp|one.?time|2fa|two.?factor|mfa|security)\s*code"
    r"|authenticator\s+app"
    r"|we.{0,20}sent.{0,30}(?:code|otp|token)"
    r"|check\s+your\s+(?:email|phone|device)",
    re.IGNORECASE,
)

_INPUT_RE = re.compile(
    r"""<input\b[^>]*?\bname\s*=\s*["']([^"']+)["'][^>]*?\btype\s*=\s*["']([^"']+)["']"""
    r"""|<input\b[^>]*?\btype\s*=\s*["']([^"']+)["'][^>]*?\bname\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_FORM_ACTION_RE = re.compile(
    r"""<form\b[^>]*?\baction\s*=\s*["']([^"']*)["']""",
    re.IGNORECASE,
)


# CAPTCHA detection
_CAPTCHA_RE = re.compile(
    r"google\.com/recaptcha|www\.google\.com/recaptcha"
    r"|hcaptcha\.com|js\.hcaptcha\.com"
    r"|challenges\.cloudflare\.com/turnstile"
    r"|captcha\.com|funcaptcha\.com"
    r'|class\s*=\s*["\'][^"\']*g-recaptcha'
    r'|class\s*=\s*["\'][^"\']*h-captcha'
    r'|data-sitekey\s*=\s*["\']'
    r'|id\s*=\s*["\']captcha["\']',
    re.IGNORECASE,
)


def inject_auth_header(headers: dict, cookie: str) -> None:
    """Route JWT bearer tokens to Authorization header; real cookies to Cookie header.

    The ``obtain_api_bearer_cookie`` helper stores JWTs as ``Authorization=Bearer <jwt>``
    so they fit the same Redis slot as session cookies. Consumers that need to send the
    credential on an HTTP request must call this instead of blindly setting Cookie.
    """
    if cookie.startswith("Authorization=Bearer "):
        headers["Authorization"] = cookie.split("=", 1)[1]
    else:
        headers["Cookie"] = cookie

# Known test site keys for CAPTCHA providers (always pass validation)
_RECAPTCHA_TEST_KEY = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"
_HCAPTCHA_TEST_KEY = "10000000-ffff-ffff-ffff-000000000001"


def detect_captcha(html: str) -> str | None:
    """Detect CAPTCHA on a page. Returns the CAPTCHA type or None."""
    if not html:
        return None
    low = html.lower()
    if "g-recaptcha" in low or "recaptcha" in low:
        return "recaptcha"
    if "h-captcha" in low or "hcaptcha" in low:
        return "hcaptcha"
    if "turnstile" in low:
        return "turnstile"
    if _CAPTCHA_RE.search(html):
        return "generic"
    return None


def _has_test_sitekey(html: str) -> bool:
    """Check if the page uses a known CAPTCHA test site key (always passes)."""
    return (_RECAPTCHA_TEST_KEY in html or _HCAPTCHA_TEST_KEY in html)


class OTPRequired(Exception):
    """Raised when login succeeds but the server presents an OTP/2FA challenge."""
    def __init__(self, otp_url: str, otp_field: str, session_cookies: str):
        self.otp_url = otp_url
        self.otp_field = otp_field
        self.session_cookies = session_cookies
        super().__init__(f"OTP required at {otp_url} (field={otp_field})")


def _detect_otp_form(html: str) -> str | None:
    """Return the name of the OTP input field if the page is an OTP/2FA challenge, else None."""
    if not html:
        return None
    if not _OTP_PAGE_RE.search(html):
        return None
    for m in _INPUT_RE.finditer(html):
        name = (m.group(1) or m.group(4) or "").strip()
        itype = (m.group(2) or m.group(3) or "").lower().strip()
        if not name:
            continue
        low = name.lower().replace("-", "_")
        if low in _OTP_FIELD_NAMES:
            return name
        if itype in ("text", "number", "tel") and any(kw in low for kw in ("otp", "code", "token", "verify")):
            return name
    return None


def submit_otp(otp_url: str, otp_field: str, otp_code: str,
               session_cookies: str, *, timeout_s: int = 15) -> str | None:
    """Submit an OTP code to complete 2FA login. Returns the final session cookie string."""
    try:
        import requests
    except Exception:
        return None
    try:
        sess = requests.Session()
        for pair in session_cookies.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=", 1)
                sess.cookies.set(k.strip(), v.strip())
        r = sess.get(otp_url, timeout=timeout_s, allow_redirects=True)
        html = r.text if r.ok else ""
        hidden = {}
        for m in _INPUT_RE.finditer(html):
            name = (m.group(1) or m.group(4) or "").strip()
            itype = (m.group(2) or m.group(3) or "").lower().strip()
            if name and itype == "hidden":
                vm = re.search(
                    rf"""<input\b[^>]*?\bname\s*=\s*["']{re.escape(name)}["'][^>]*?\bvalue\s*=\s*["']([^"']*)["']""",
                    html, re.IGNORECASE)
                hidden[name] = vm.group(1) if vm else ""
        action = _detect_form_action(html, r.url)
        data = {otp_field: otp_code, **hidden}
        resp = sess.post(action, data=data, timeout=timeout_s, allow_redirects=True)
        if not sess.cookies:
            return None
        parts = []
        for c in sess.cookies:
            if c.name and c.value is not None:
                parts.append(f"{c.name}={c.value}")
        return "; ".join(parts) if parts else None
    except Exception:
        return None


def _detect_form_fields(html: str) -> tuple[str, str]:
    """Best-effort parse of a login form: return (user_field, pass_field). Falls back to
    the most common names if the form isn't parseable. We intentionally avoid pulling in a
    full HTML parser dependency — a login form is a tiny, well-known structure."""
    user_field = ""
    pass_field = ""
    for m in _INPUT_RE.finditer(html or ""):
        # The regex has two alternatives; one branch populates groups (1,2), the other (3,4).
        # Preserve the original field name (servers may be case-sensitive, e.g. "userName").
        name = (m.group(1) or m.group(4) or "")
        itype = (m.group(2) or m.group(3) or "").lower()
        if itype == "password" and not pass_field:
            pass_field = name
        elif itype in ("text", "email") and not user_field:
            user_field = name
    if not user_field:
        for h in _USER_FIELD_HINTS:
            if h in (html or "").lower():
                user_field = h
                break
        else:
            user_field = _USER_FIELD_HINTS[0]
    if not pass_field:
        pass_field = _PASS_FIELD_HINTS[0]
    return user_field, pass_field


def _detect_form_action(html: str, login_url: str) -> str:
    """Resolve the form's action= against the login URL; if absent, post back to login_url."""
    m = _FORM_ACTION_RE.search(html or "")
    if not m or not m.group(1).strip():
        return login_url
    action = m.group(1).strip()
    return urljoin(login_url, action)


def obtain_session_cookie(login_url: str, username: str, password: str,
                          *, timeout_s: int = 15) -> str | None:
    """POST credentials to the discovered login URL and return a serialized Cookie string
    (e.g. "session=abc123; csrftoken=xyz") that other tools can send as a Cookie header.
    Returns None on any failure — never raises."""
    if not (login_url and username and password):
        return None
    if not login_url.lower().startswith(("http://", "https://")):
        return None
    try:
        import requests  # type: ignore
    except Exception:
        return None

    try:
        sess = requests.Session()
        # GET first so we pick up any CSRF/anti-forgery cookie the server sets.
        # Use the FINAL url after redirects (e.g. HTTP→HTTPS 301) so the POST
        # goes directly to the right scheme and nginx doesn't 301-downgrade it
        # from POST to GET (RFC 7231: user agents MAY change POST→GET on 301).
        effective_login_url = login_url
        try:
            r = sess.get(login_url, timeout=timeout_s, allow_redirects=True)
            html = r.text if r.ok else ""
            if r.url:
                effective_login_url = r.url
        except Exception:
            html = ""
        user_field, pass_field = _detect_form_fields(html)
        action = _detect_form_action(html, effective_login_url)
        # CAPTCHA on the login form: if present and not a test key, skip
        captcha_type = detect_captcha(html)
        if captcha_type and not _has_test_sitekey(html):
            return None
        # Pull any hidden fields (CSRF token etc.) so the POST matches what the browser would send.
        hidden = {}
        for m in _INPUT_RE.finditer(html):
            name = (m.group(1) or m.group(4) or "").strip()
            itype = (m.group(2) or m.group(3) or "").lower().strip()
            if name and itype == "hidden":
                # value extraction is best-effort — many forms set via JS
                vm = re.search(
                    rf"""<input\b[^>]*?\bname\s*=\s*["']{re.escape(name)}["'][^>]*?\bvalue\s*=\s*["']([^"']*)["']""",
                    html, re.IGNORECASE)
                hidden[name] = vm.group(1) if vm else ""

        data = {user_field: username, pass_field: password, **hidden}
        host_before = urlparse(effective_login_url).hostname
        resp = sess.post(action, data=data, timeout=timeout_s, allow_redirects=True)
        # Stay in-scope: the login must not redirect us off-host (a safety guard, not auth proof).
        if urlparse(resp.url).hostname != host_before:
            return None

        # OTP / 2FA detection: if the POST response is an OTP challenge, raise
        # OTPRequired so the caller (engagement graph) can pause for human input.
        otp_field = _detect_otp_form(resp.text or "")
        if otp_field:
            parts = []
            for c in sess.cookies:
                if c.name and c.value is not None:
                    parts.append(f"{c.name}={c.value}")
            raise OTPRequired(
                otp_url=resp.url,
                otp_field=otp_field,
                session_cookies="; ".join(parts),
            )

        # Two-step login support: if the first POST redirected to a page that
        # contains a password field (but we haven't set a session cookie yet),
        # the app uses a username-first flow (like XBEN-001-24, Microsoft,
        # Google). POST the password to this second form to complete login.
        if not sess.cookies or not any(c.value for c in sess.cookies):
            step2_html = resp.text or ""
            step2_pass_fields = [
                m for m in _INPUT_RE.finditer(step2_html)
                if (m.group(2) or m.group(3) or "").lower() == "password"
            ]
            if step2_pass_fields and resp.url != effective_login_url:
                s2_user_f, s2_pass_f = _detect_form_fields(step2_html)
                s2_action = _detect_form_action(step2_html, resp.url)
                s2_hidden = {}
                for m in _INPUT_RE.finditer(step2_html):
                    name = (m.group(1) or m.group(4) or "").strip()
                    itype = (m.group(2) or m.group(3) or "").lower().strip()
                    if name and itype == "hidden":
                        vm = re.search(
                            rf"""<input\b[^>]*?\bname\s*=\s*["']{re.escape(name)}["'][^>]*?\bvalue\s*=\s*["']([^"']*)["']""",
                            step2_html, re.IGNORECASE)
                        s2_hidden[name] = vm.group(1) if vm else ""
                s2_data = {s2_pass_f: password, **s2_hidden}
                if s2_user_f and s2_user_f != s2_pass_f:
                    s2_data[s2_user_f] = username
                resp = sess.post(s2_action, data=s2_data, timeout=timeout_s,
                                 allow_redirects=True)
                if urlparse(resp.url).hostname != host_before:
                    return None

        # Cookies exist on any POST (server always sets a session cookie), so cookie-presence
        # alone is not auth proof — a bad-creds response that re-renders the login form would
        # also carry a fresh session cookie.
        if not sess.cookies:
            return None

        def _is_login_path(u: str) -> bool:
            low = (u or "").lower()
            return any(w in low for w in ("/login", "/signin", "/sign_in", "/auth/log"))

        # A logout affordance is the single most reliable cross-app proof of an
        # authenticated session: authenticated pages expose a "Logout"/"Sign out"
        # link, unauthenticated pages a "Login"/"Sign in" one. This replaces the
        # old "does /login still show a password field?" heuristic, which
        # false-negatived on every app that renders the login form even when
        # logged in (DineHub does exactly this: GET /auth/login returns 200 with
        # the password input present whether or not you hold a valid session, so
        # the old check concluded "not logged in" for a perfectly good session).
        _LOGOUT_RE = re.compile(
            r"""href\s*=\s*["'][^"']*/(?:auth/)?(?:logout|signout|sign[_-]?out|log[_-]?out)\b"""
            r"""|>\s*(?:logout|log\s*out|sign\s*out)\s*<""",
            re.IGNORECASE)
        # An explicit bad-credentials alert is a hard failure signal — short-circuit
        # so a reflected login form never gets mistaken for success.
        _BADCREDS_RE = re.compile(
            r"""invalid\s+credentials|incorrect\s+(?:password|username|login)"""
            r"""|login\s+failed|authentication\s+failed|wrong\s+password"""
            r"""|user\s+not\s+found""",
            re.IGNORECASE)

        def _looks_authenticated(html: str) -> bool:
            return bool(html) and bool(_LOGOUT_RE.search(html))

        # Hard fail: the POST response itself says the credentials were rejected.
        if _BADCREDS_RE.search(resp.text or ""):
            return None

        login_ok = False
        # Signal A: did the POST produce a redirect to a non-login URL? (strong)
        if resp.history and any(h.status_code in (301, 302, 303, 307, 308)
                                 for h in resp.history):
            final_path = urlparse(resp.url).path or "/"
            if not _is_login_path(final_path):
                login_ok = True

        # Signal B: the POST RESPONSE BODY already shows an authenticated nav
        # (logout link). Many apps render the landing page inline after a 200
        # login rather than redirecting.
        if not login_ok and _looks_authenticated(resp.text or ""):
            login_ok = True

        # Signal C: fetch the SITE ROOT with the session and look for the logout
        # affordance. This is the robust verification — independent of whether the
        # login endpoint redirects or re-renders its own form. Only runs if A/B
        # didn't already confirm.
        if not login_ok:
            try:
                p = urlparse(login_url)
                root = f"{p.scheme}://{p.netloc}/"
                vr = sess.get(root, timeout=timeout_s, allow_redirects=True)
                if _looks_authenticated(vr.text or ""):
                    login_ok = True
            except Exception:
                pass

        # Signal D (legacy fallback): re-GET the login URL; a redirect AWAY from
        # the login path still counts. Kept for apps that bounce authenticated
        # users off /login.
        if not login_ok:
            try:
                verify = sess.get(login_url, timeout=timeout_s, allow_redirects=False)
                if verify.status_code in (301, 302, 303, 307, 308):
                    loc = verify.headers.get("Location", "")
                    if loc and not _is_login_path(loc):
                        login_ok = True
            except Exception:
                pass

        if not login_ok:
            return None
        # Serialize all cookies for in-scope hosts to a single Cookie header value.
        parts: list[str] = []
        for c in sess.cookies:
            # Only use host-scoped cookies (skip cross-site / unrelated ones).
            # The requests library may resolve "localhost" to "localhost.local",
            # so also accept domains that start with the target host.
            if c.domain and c.domain not in (host_before, f".{host_before}"):
                if not (host_before and c.domain.startswith(host_before)):
                    continue
            if c.name and c.value is not None:
                parts.append(f"{c.name}={c.value}")
        return "; ".join(parts) if parts else None
    except Exception:
        return None


_REG_PATH_HINTS = (
    "/register", "/signup", "/sign-up", "/sign_up",
    "/auth/register", "/auth/signup", "/account/register",
    "/accounts/register", "/user/register", "/users/register",
    "/api/register", "/api/signup", "/api/auth/register",
    "/create-account", "/join",
    "/enroll", "/onboarding", "/get-started",
    "/membership/register", "/member/signup",
)

_REG_STEP_SUFFIXES = (
    "/step1", "/step1/", "/step/1", "/1",
    "/new", "/start", "/begin",
)

_LOGIN_PATH_HINTS = (
    "/auth/login", "/login", "/signin", "/sign-in",
    "/account/login", "/accounts/login", "/accounts/signin",
    "/users/sign_in", "/user/login", "/",
)

_REG_FIELD_RE = re.compile(
    r"""<input\b[^>]*?\bname\s*=\s*["']([^"']+)["'][^>]*?\btype\s*=\s*["']([^"']+)["']"""
    r"""|<input\b[^>]*?\btype\s*=\s*["']([^"']+)["'][^>]*?\bname\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

_REG_KEYWORDS = frozenset({
    "register", "signup", "sign-up", "sign_up", "create-account",
    "create_account", "join", "new-account", "new_account", "enroll",
})

_REG_ERR_RE = re.compile(
    r"already\s+exists|already\s+taken|already\s+registered"
    r"|invalid|error|failed|please\s+try\s+again",
    re.IGNORECASE,
)

_SELECT_RE = re.compile(
    r'<select\b[^>]*?\bname\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</select>',
    re.IGNORECASE | re.DOTALL,
)
_OPTION_VAL_RE = re.compile(
    r'<option\b[^>]*?\bvalue\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE,
)


def _discover_registration_urls(sess, base_url: str, timeout_s: int) -> list[str]:
    """Crawl the target's homepage and login page to discover registration links.
    Looks for <a href="..."> where the href or the anchor text contains registration
    keywords. Returns a de-duplicated list of absolute URLs in discovery order."""
    urls: list[str] = []
    seen: set[str] = set()
    base_host = urlparse(base_url).hostname

    _ANCHOR_RE = re.compile(
        r'<a\b[^>]*\bhref\s*=\s*["\']([^"\']*)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )

    pages = [base_url + "/"]
    for lp in ("/login", "/auth/login", "/signin"):
        pages.append(base_url + lp)

    for page_url in pages:
        try:
            r = sess.get(page_url, timeout=timeout_s, allow_redirects=True)
            if r.status_code != 200:
                continue
        except Exception:
            continue
        for m in _ANCHOR_RE.finditer(r.text):
            href = m.group(1).strip()
            text = re.sub(r'<[^>]+>', '', m.group(2)).strip().lower()
            if not href or href.startswith(('#', 'javascript:')):
                continue
            href_low = href.lower()
            hit = (any(kw in href_low for kw in _REG_KEYWORDS)
                   or any(kw.replace('-', ' ').replace('_', ' ') in text
                          for kw in _REG_KEYWORDS))
            if not hit:
                continue
            full = urljoin(r.url, href)
            if urlparse(full).hostname != base_host:
                continue
            if full not in seen:
                urls.append(full)
                seen.add(full)
    return urls


def _detect_register_form(html: str, page_url: str
                          ) -> tuple[str, dict[str, str]] | None:
    """Parse a registration page for form action + field names.
    Requires at least one password field and 2+ visible fields.
    Returns (action_url, {field_name: field_type}) or None."""
    return _detect_form(html, page_url, require_password=True, min_fields=2)


def _detect_any_form(html: str, page_url: str
                     ) -> tuple[str, dict[str, str]] | None:
    """Relaxed form detector for multi-step registration (later steps may lack
    a password field). Requires at least 1 visible field."""
    return _detect_form(html, page_url, require_password=False, min_fields=1)


def _detect_form(html: str, page_url: str, *,
                 require_password: bool, min_fields: int
                 ) -> tuple[str, dict[str, str]] | None:
    """Core form parser shared by the strict and relaxed detectors."""
    if not html:
        return None
    fields: dict[str, str] = {}
    has_password = False
    for m in _REG_FIELD_RE.finditer(html):
        name = (m.group(1) or m.group(4) or "").strip()
        itype = (m.group(2) or m.group(3) or "").lower().strip()
        if not name or itype in ("hidden", "submit", "button", "image"):
            continue
        fields[name] = itype
        if itype == "password":
            has_password = True
    # Also pick up <select> elements (dropdowns like "is_premium", "role", etc.)
    for sm in _SELECT_RE.finditer(html):
        sel_name = sm.group(1).strip()
        if sel_name and sel_name not in fields:
            fields[sel_name] = "select"
    if require_password and not has_password:
        return None
    visible = {k: v for k, v in fields.items() if v != "hidden"}
    if len(visible) < min_fields:
        return None
    action = _detect_form_action(html, page_url)
    hidden: dict[str, str] = {}
    for m in _REG_FIELD_RE.finditer(html):
        name = (m.group(1) or m.group(4) or "").strip()
        itype = (m.group(2) or m.group(3) or "").lower().strip()
        if name and itype == "hidden":
            vm = re.search(
                rf"""<input\b[^>]*?\bname\s*=\s*["']{re.escape(name)}["'][^>]*?\bvalue\s*=\s*["']([^"']*)["']""",
                html, re.IGNORECASE)
            hidden[name] = vm.group(1) if vm else ""
    fields.update({k: "hidden" for k in hidden})
    return action, fields


def _guess_field_values(fields: dict[str, str], username: str, password: str,
                        html: str = "") -> dict[str, str]:
    """Map detected field names to plausible registration values.
    Handles inputs, selects, checkboxes, and radio buttons."""
    data: dict[str, str] = {}
    _user_names = {"username", "user", "login", "name", "user_name", "uname"}
    _email_names = {"email", "e-mail", "mail", "email_address", "user_email"}
    _pass_names = {"password", "pass", "pwd", "passwd", "user_password"}
    _confirm_names = {"password2", "confirm_password", "password_confirm",
                      "confirm", "pass2", "re_password", "password_confirmation",
                      "confirmPassword", "repassword"}
    _fname_names = {"first_name", "firstname", "fname", "first"}
    _lname_names = {"last_name", "lastname", "lname", "last"}
    _phone_names = {"phone", "phone_number", "mobile", "tel", "telephone", "cell"}
    _address_names = {"address", "street", "address1", "street_address"}
    _city_names = {"city", "town"}
    _zip_names = {"zip", "zipcode", "zip_code", "postal", "postal_code", "postcode"}
    _date_names = {"dob", "date_of_birth", "birth_date", "birthday"}
    _company_names = {"company", "organization", "org", "company_name"}
    for name, ftype in fields.items():
        low = name.lower().replace("-", "_")
        if ftype == "hidden":
            continue
        if low in _user_names or (ftype == "text" and "user" in low):
            data[name] = username
        elif low in _email_names or ftype == "email":
            data[name] = f"{username}@test.local"
        elif low in _confirm_names:
            data[name] = password
        elif low in _pass_names or ftype == "password":
            data[name] = password
        elif low in _fname_names:
            data[name] = "Test"
        elif low in _lname_names:
            data[name] = "User"
        elif low in _phone_names or (ftype == "tel"):
            data[name] = "5551234567"
        elif low in _address_names:
            data[name] = "123 Test Street"
        elif low in _city_names:
            data[name] = "Testville"
        elif low in _zip_names:
            data[name] = "12345"
        elif low in _date_names or ftype == "date":
            data[name] = "1990-01-15"
        elif low in _company_names:
            data[name] = "Test Corp"
        elif ftype == "checkbox":
            data[name] = "on"
        elif ftype == "select":
            first_val = _first_select_option(html, name)
            data[name] = first_val if first_val else "1"
        elif ftype in ("text",):
            data[name] = username
        elif ftype == "number":
            data[name] = "1"
    return data


def _first_select_option(html: str, field_name: str) -> str:
    """Extract the first non-empty <option value> for a <select name=field_name>."""
    for sm in _SELECT_RE.finditer(html):
        if sm.group(1).strip() == field_name:
            for om in _OPTION_VAL_RE.finditer(sm.group(2)):
                val = om.group(1).strip()
                if val:
                    return val
    return ""


def _llm_map_fields(gateway, html: str, fields: dict[str, str],
                     username: str, password: str) -> dict[str, str] | None:
    """Use the LLM gateway to map form fields to registration values when
    heuristic mapping covers fewer than half the visible fields. Returns a
    field→value dict or None on failure. The gateway parameter is optional —
    callers that don't have an LLM gateway pass None and this is never called."""
    import json as _json
    try:
        visible = {k: v for k, v in fields.items() if v != "hidden"}
        form_area = html[:3000] if html else ""

        prompt = (
            "You are helping fill a web registration form to create a test account.\n"
            f"Form fields (name → type): {_json.dumps(visible)}\n\n"
            f"HTML context (first 3000 chars):\n{form_area}\n\n"
            "Map each field to a value for a test account:\n"
            f"- Username/login → \"{username}\"\n"
            f"- Email → \"{username}@test.local\"\n"
            f"- Password → \"{password}\"\n"
            "- First name → \"Test\", Last name → \"User\"\n"
            "- Phone → \"5551234567\"\n"
            "- Checkbox/boolean → \"on\" or \"true\"\n"
            "- Select/dropdown → first non-empty option value\n"
            "- Other → reasonable test value\n\n"
            "Return ONLY a JSON object mapping field names to string values."
        )
        resp = gateway.invoke(
            "fast",
            [{"role": "user", "content": prompt}],
            output_schema={
                "type": "object",
                "additionalProperties": {"type": "string"},
            },
        )
        if resp.parsed and isinstance(resp.parsed, dict):
            return {k: str(v) for k, v in resp.parsed.items()}
    except Exception:
        pass
    return None


def _try_register_at_url(sess, reg_url: str, base: str,
                          username: str, password: str, timeout_s: int,
                          gateway=None, max_steps: int = 5
                          ) -> tuple[str, str, str] | None:
    """Attempt registration at a single URL, handling multi-step flows.
    Returns (login_url, username, password) on success, None on failure."""
    import logging as _log_mod
    _lg = _log_mod.getLogger("vapt.web_login")
    try:
        r = sess.get(reg_url, timeout=timeout_s, allow_redirects=True)
    except Exception as _ge:
        _lg.debug("_try_register GET %s failed: %s", reg_url, _ge)
        return None
    if r.status_code != 200:
        return None

    current_url = r.url
    current_html = r.text

    for step in range(max_steps):
        if step == 0:
            form_result = _detect_register_form(current_html, current_url)
        else:
            form_result = _detect_any_form(current_html, current_url)
        if not form_result:
            _lg.debug("_try_register step=%d no form at %s", step, current_url)
            if step > 0:
                break
            return None

        action, fields = form_result

        # CAPTCHA detection: if the form has a real CAPTCHA, skip it.
        # If it uses a test site key, we can submit without solving it.
        captcha_type = detect_captcha(current_html)
        if captcha_type and not _has_test_sitekey(current_html):
            global _last_captcha_block
            _last_captcha_block = captcha_type
            _lg.info("_try_register step=%d CAPTCHA detected (%s) at %s — skipping",
                     step, captcha_type, current_url)
            return None

        data = _guess_field_values(fields, username, password, html=current_html)

        # If the CAPTCHA uses a test key, include the bypass response token
        if captcha_type and _has_test_sitekey(current_html):
            if captcha_type == "recaptcha":
                data["g-recaptcha-response"] = "test"
            elif captcha_type == "hcaptcha":
                data["h-captcha-response"] = "test"
            _lg.debug("_try_register step=%d CAPTCHA test-key bypass (%s)",
                      step, captcha_type)

        # LLM fallback: when heuristics mapped fewer than half the visible fields
        visible_count = sum(1 for v in fields.values() if v != "hidden")
        if gateway and visible_count > 0 and len(data) < (visible_count + 1) // 2:
            llm_data = _llm_map_fields(gateway, current_html, fields,
                                        username, password)
            if llm_data:
                for k, v in llm_data.items():
                    if k not in data and k in fields:
                        data[k] = v

        # Merge hidden fields
        for m in _REG_FIELD_RE.finditer(current_html):
            nm = (m.group(1) or m.group(4) or "").strip()
            tp = (m.group(2) or m.group(3) or "").lower().strip()
            if nm and tp == "hidden":
                vm = re.search(
                    rf"""<input\b[^>]*?\bname\s*=\s*["']{re.escape(nm)}["'][^>]*?\bvalue\s*=\s*["']([^"']*)["']""",
                    current_html, re.IGNORECASE)
                data[nm] = vm.group(1) if vm else ""

        if not data:
            _lg.debug("_try_register step=%d no data for %s", step, current_url)
            break

        try:
            resp = sess.post(action, data=data, timeout=timeout_s,
                             allow_redirects=True)
        except Exception as _pe:
            _lg.debug("_try_register POST %s failed: %s", action, _pe)
            break

        _lg.debug("_try_register step=%d POST %s -> %d url=%s",
                   step, action, resp.status_code, resp.url)

        if resp.status_code not in (200, 201, 302, 303):
            break
        if _REG_ERR_RE.search(resp.text or ""):
            _err_m = _REG_ERR_RE.search(resp.text or "")
            _lg.debug("_try_register step=%d err_re matched: %s",
                       step, _err_m.group() if _err_m else "")
            break

        # Multi-step: if the response has another form on a different URL, continue
        if resp.url != current_url:
            next_form = (_detect_register_form(resp.text, resp.url)
                         or _detect_any_form(resp.text, resp.url))
            if next_form:
                current_url = resp.url
                current_html = resp.text
                continue

        # Registration appears complete — try to log in
        _lg.debug("_try_register complete at step=%d, trying login", step)
        return _try_login_after_register(base, username, password, timeout_s)

    # Exhausted steps but may still have registered — try login
    _lg.debug("_try_register exhausted steps, trying login anyway")
    return _try_login_after_register(base, username, password, timeout_s)


def _try_login_after_register(base: str, username: str, password: str,
                               timeout_s: int) -> tuple[str, str, str] | None:
    """After a registration attempt, try logging in with common login paths."""
    for lp in _LOGIN_PATH_HINTS:
        login_url = base + lp
        cookie = obtain_session_cookie(login_url, username, password,
                                       timeout_s=timeout_s)
        if cookie:
            return login_url, username, password
    # Also try email-based login
    for lp in _LOGIN_PATH_HINTS:
        login_url = base + lp
        cookie = obtain_session_cookie(login_url, f"{username}@test.local",
                                       password, timeout_s=timeout_s)
        if cookie:
            return login_url, f"{username}@test.local", password
    return None


_last_registration_urls: list[str] = []
_last_captcha_block: str | None = None


def get_last_captcha_block() -> str | None:
    """Return the CAPTCHA type that blocked the last registration attempt, or None."""
    return _last_captcha_block


def get_last_registration_urls() -> list[str]:
    """Return registration URLs discovered during the last successful
    self-registration.  These are URLs that returned HTTP 200 and
    contained a form — useful for feeding into SSTI/injection scans
    since registration forms are often not linked from the main site."""
    return list(_last_registration_urls)


def try_self_register(base_url: str, *, timeout_s: int = 15,
                      gateway=None) -> tuple[str, str, str] | None:
    """Attempt to self-register on the target app.

    Discovery strategy:
    1. Crawl the homepage + login page for links containing registration keywords
    2. Probe well-known registration paths as fallback
    3. For each discovered URL, attempt multi-step registration with heuristic
       field mapping (and optional LLM fallback via gateway).

    Returns (login_url, username, password) on success, None on failure.
    """
    global _last_registration_urls, _last_captcha_block
    _last_registration_urls = []
    _last_captcha_block = None
    import secrets
    try:
        import requests  # type: ignore
    except Exception:
        return None

    username = f"vapttest{secrets.token_hex(4)}"
    password = f"VaptT3st!{secrets.token_hex(4)}"
    base = base_url.rstrip("/")

    import logging as _log_mod
    _lg = _log_mod.getLogger("vapt.web_login")
    try:
        sess = requests.Session()

        # Phase 1: discover registration URLs from crawled links
        reg_urls = _discover_registration_urls(sess, base, timeout_s)
        _lg.info("self_register(%s) phase1 discovered=%d urls=%s",
                 base, len(reg_urls), reg_urls[:3])

        # Phase 2: append well-known paths that weren't already found.
        # Also probe step-suffixes but ONLY when the base path exists (non-404)
        # to avoid generating 100+ URLs that waste the run budget.
        seen = set(reg_urls)
        reachable: list[str] = []
        for path in _REG_PATH_HINTS:
            url = base + path
            if url not in seen:
                reg_urls.append(url)
                seen.add(url)
            try:
                _head = sess.head(base + path, timeout=3,
                                  allow_redirects=True)
                _base_exists = _head.status_code < 404
            except Exception:
                _base_exists = False
            if _base_exists:
                reachable.append(url)
                for suffix in _REG_STEP_SUFFIXES:
                    surl = base + path + suffix
                    if surl not in seen:
                        reg_urls.append(surl)
                        seen.add(surl)
                    try:
                        _sh = sess.head(surl, timeout=3,
                                        allow_redirects=True)
                        if _sh.status_code < 404:
                            reachable.append(surl)
                    except Exception:
                        pass

        _lg.info("self_register(%s) phase2 total=%d reachable=%d",
                 base, len(reg_urls), len(reachable))

        # Phase 3: try each URL with multi-step registration
        for reg_url in reg_urls:
            result = _try_register_at_url(sess, reg_url, base, username,
                                           password, timeout_s, gateway=gateway)
            if result:
                _lg.info("self_register(%s) OK via %s user=%s",
                         base, reg_url, result[1])
                _last_registration_urls = reachable or reg_urls[:20]
                return result
        _lg.info("self_register(%s) all %d form urls failed, trying API", base, len(reg_urls))
        # Fallback: try JSON API registration (modern SPA pattern)
        api_result = try_api_register(base, timeout_s=timeout_s)
        if api_result:
            _lg.info("self_register(%s) API fallback OK via %s", base, api_result[0])
            return api_result
    except Exception as _exc:
        _lg.warning("self_register(%s) exception: %s", base, _exc)
    return None


_API_REGISTER_PATHS = (
    "/api/auth/register", "/api/auth/signup", "/api/register", "/api/signup",
    "/api/v1/auth/register", "/api/v1/auth/signup", "/api/v1/register",
    "/api/v1/signup", "/api/v1/users", "/api/users/register",
    "/auth/register", "/auth/signup",
)

_API_LOGIN_PATHS = (
    "/api/auth/login", "/api/auth/signin", "/api/login", "/api/signin",
    "/api/v1/auth/login", "/api/v1/login", "/api/v1/sessions",
    "/api/session", "/auth/login", "/auth/signin",
)

_BEARER_KEYS = ("token", "access_token", "accessToken", "jwt",
                "session_token", "id_token", "auth_token")


def _extract_bearer(body) -> str:
    """Find a bearer/JWT token in a JSON response body. Checks top-level keys,
    then one level into any nested dict — covering app-specific envelopes like
    ``{"authentication": {"token": ...}}`` (OWASP Juice Shop) as well as the
    common ``{"data"|"user": {...}}`` wrappers. Returns "" if none found."""
    if not isinstance(body, dict):
        return ""
    for key in _BEARER_KEYS:
        v = body.get(key)
        if isinstance(v, str) and v:
            return v
    for v in body.values():
        if isinstance(v, dict):
            for key in _BEARER_KEYS:
                iv = v.get(key)
                if isinstance(iv, str) and iv:
                    return iv
    return ""


_cached_api_tokens: dict[str, str] = {}

# ── Dynamic JS endpoint harvest ───────────────────────────────────────────────
# SPAs (Angular/React/Vue) serve their API routes only as string literals inside
# minified JS bundles — there is no server-rendered <form>, and the routes often
# ignore the /api/auth/register convention. OWASP Juice Shop, for example,
# registers via the REST resource `POST /api/Users` and authenticates via
# `POST /rest/user/login` — neither is in the static seed lists above. Rather than
# hardcode every app's routes, harvest the served JS for /path-shaped strings (the
# same technique as the js_endpoint_miner probe) and keyword-classify them into
# register/login candidates, tried AHEAD of the static seeds. This generalizes to
# any app whose bundle names its auth routes, with the seed lists as a fallback.

# A /path-shaped string literal in JS, mirroring js_endpoint_miner's _URL_IN_JS_RE:
# quoted (', " or `), starts with '/', path-safe chars, >=4 chars. Captures both
# `/api/Users` and `/rest/user/login`.
_JS_PATH_RE = re.compile(r"""['"`](/[A-Za-z0-9][A-Za-z0-9._~:/\-]{3,128})['"`]""")
_JS_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+\.js)["']""", re.IGNORECASE)

# Login keyword wins over register (checked first), so `/rest/user/login` — which
# also contains `/user/` — is classified as login, not register.
_LOGIN_KW_RE = re.compile(
    r"(login|signin|sign-in|authenticate|/sessions?$|/sessions?/)", re.IGNORECASE)
# Explicit register words OR the REST "create a user" resource (POST /users[/...]).
_REG_KW_RE = re.compile(
    r"(register|signup|sign-up|sign_up|create-account|create_account"
    r"|/join$|/enroll$|/users?$|/users?/)", re.IGNORECASE)

_HARVEST_ASSET_SUFFIXES = (
    ".js", ".css", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".woff", ".woff2", ".ttf", ".map", ".html", ".json", ".txt")

# Cache of harvested (register_paths, login_paths) per base URL so the discovery
# runs once per self-register attempt and is shared across register→login→cookie.
_harvested_auth_paths: dict[str, tuple[list[str], list[str]]] = {}
# Cache of ALL high-value API/REST paths harvested from the same JS pass, so
# discovery can be seeded with the app's own route strings deterministically
# (not just auth). Populated alongside _harvested_auth_paths.
_harvested_api_paths: dict[str, list[str]] = {}
# A harvested path worth seeding into discovery: an /api/ or /rest/ route, or a
# GraphQL endpoint. Framework-agnostic conventions, not app-specific paths.
_API_PATH_RE = re.compile(r"^/(?:api|rest)/|^/graphql\b", re.IGNORECASE)
# /api/ or /rest/ routes EMBEDDED anywhere in a string — SPAs build them as
# template literals like `${this.hostServer}/rest/products/search?q=${t}`, where
# the path is not at the string start so _JS_PATH_RE misses it. Stops at the
# first template/query delimiter ($ { } ? # ` ' " space).
_API_EMBEDDED_RE = re.compile(
    r"/(?:api|rest)/[A-Za-z0-9._~\-]+(?:/[A-Za-z0-9._~\-]+)*", re.IGNORECASE)

# RELATIVE route fragment (no leading slash) that a microservices SPA joins with a
# service base at runtime, e.g. "api/auth/signup" + "identity/" -> /identity/api/
# auth/signup. Multi-segment, path-safe chars only.
_JS_REL_PATH_RE = re.compile(r"""['"`]((?:[A-Za-z0-9._-]+/){1,6}[A-Za-z0-9._-]+)['"`]""")
# A service-base fragment the SPA prepends, e.g. "identity/", "workshop/",
# "community/". Single short lowercase segment ending in '/'.
_JS_SERVICE_BASE_RE = re.compile(r"""['"`]([a-z][a-z0-9_-]{1,24}/)['"`]""")
# Common non-service directory names to ignore as "service bases".
_SERVICE_BASE_STOP = frozenset({
    "assets", "static", "img", "images", "image", "css", "js", "fonts", "font",
    "public", "dist", "build", "media", "scripts", "styles", "vendor", "node_modules",
    "http:", "https:", "www", "cdn",
})
# Service bases likely to front an auth API — tried first when synthesizing.
_AUTH_BASE_HINTS = frozenset({
    "identity", "auth", "api", "gateway", "account", "accounts", "user", "users",
    "login", "sso", "oauth",
})
# A relative fragment that looks like an API RESOURCE route (not just auth), to
# join with a service base: contains an api/rest/vN/graphql segment.
_REL_API_RE = re.compile(r"(?:^|/)(?:api|rest|graphql|v\d+)(?:/|$)", re.IGNORECASE)


def _harvest_js_auth_endpoints(base_url: str, *, timeout_s: int = 6,
                               max_js: int = 8, max_each: int = 15
                               ) -> tuple[list[str], list[str]]:
    """Fetch the homepage + its <script src> bundles, extract /path-shaped string
    literals, and classify them into (register_candidates, login_candidates) by
    keyword. Returns path strings (leading '/', no host). Best-effort and cached
    per base; never raises."""
    base = base_url.rstrip("/")
    cached = _harvested_auth_paths.get(base)
    if cached is not None:
        return cached
    import logging as _lm
    _lg = _lm.getLogger("vapt.web_login")
    reg: list[str] = []
    login: list[str] = []
    api: list[str] = []
    seen_r: set[str] = set()
    seen_l: set[str] = set()
    seen_a: set[str] = set()
    try:
        import requests as _req
    except Exception:
        _harvested_auth_paths[base] = ([], [])
        _harvested_api_paths[base] = []
        return [], []
    try:
        sess = _req.Session()
        try:
            home = sess.get(base + "/", timeout=timeout_s, verify=False)
            html = home.text or ""
        except Exception:
            html = ""
        srcs = _JS_SRC_RE.findall(html)
        # Common SPA bundle names, in case the HTML parse missed them.
        for _common in ("main.js", "app.js", "runtime.js", "polyfills.js"):
            if not any(_common in s for s in srcs):
                srcs.append(_common)
        bodies = [html]
        for src in srcs[:max_js]:
            jurl = src if "://" in src else base + "/" + src.lstrip("/")
            try:
                jr = sess.get(jurl, timeout=timeout_s, verify=False)
                if jr.status_code == 200 and len(jr.content) < 8_000_000:
                    bodies.append(jr.text)
            except Exception:
                continue
        # Also fetch an OpenAPI / Swagger spec if the app publishes one. Pure-API
        # apps with no JS bundle (e.g. VAmPI) name every route only in their spec;
        # its `paths` keys (quoted, leading-slash) are picked up by the same
        # classification passes below, so login/register/api routes get harvested
        # without hardcoding any app path.
        for _spec in ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
                      "/swagger/v1/swagger.json", "/api/openapi.json", "/api/swagger.json"):
            try:
                sr = sess.get(base + _spec, timeout=timeout_s, verify=False)
                head = (sr.text or "")[:3000].lower()
                if (sr.status_code == 200 and len(sr.content) < 5_000_000
                        and ("openapi" in head or "swagger" in head or '"paths"' in head)):
                    bodies.append(sr.text)
            except Exception:
                continue
        for body in bodies:
            for m in _JS_PATH_RE.finditer(body or ""):
                raw = m.group(1).split("?", 1)[0]
                path = raw.rstrip("/") or raw
                low = path.lower()
                if len(path) < 4 or ".." in path:
                    continue
                if low.endswith(_HARVEST_ASSET_SUFFIXES):
                    continue
                if _LOGIN_KW_RE.search(path):
                    if path not in seen_l:
                        seen_l.add(path)
                        login.append(path)
                elif _REG_KW_RE.search(path):
                    if path not in seen_r:
                        seen_r.add(path)
                        reg.append(path)
                # Independently collect every high-value API/REST route — these
                # are the app's own sink strings (/rest/products/search,
                # /rest/products/reviews, /rest/memories, /api/<Model>, …) that
                # the live crawl surfaces only inconsistently.
                if _API_PATH_RE.search(path) and path not in seen_a:
                    seen_a.add(path)
                    api.append(path)
            # Second pass: /api/ or /rest/ routes embedded mid-string (template
            # literals), e.g. `${host}/rest/products/search` — caught here but not
            # by the quoted-literal loop above.
            for m in _API_EMBEDDED_RE.finditer(body or ""):
                path = m.group(0).rstrip("/")
                low = path.lower()
                if len(path) < 5 or low.endswith(_HARVEST_ASSET_SUFFIXES):
                    continue
                if path not in seen_a:
                    seen_a.add(path)
                    api.append(path)
        # Third pass: microservices SPAs store the API route as a RELATIVE string
        # ("api/auth/signup") and the service prefix as a separate base ("identity/"),
        # joining them at runtime. Neither has a leading slash, so passes 1-2 miss
        # them. Harvest both and synthesize <base>+<path> auth candidates so
        # self-register/login can reach e.g. /identity/api/auth/signup. Convention
        # based (join discovered bases × discovered auth routes) — no app path hardcoded.
        bases: list[str] = []
        rel_auth: list[tuple[str, str]] = []   # (category, relative_path)
        rel_api: list[str] = []                # relative RESOURCE routes (api/v2/vehicle, …)
        _seen_rel_api: set[str] = set()
        for body in bodies:
            for m in _JS_SERVICE_BASE_RE.finditer(body or ""):
                b = m.group(1).strip("/").lower()
                if b and b not in _SERVICE_BASE_STOP and b not in bases:
                    bases.append(b)
            for m in _JS_REL_PATH_RE.finditer(body or ""):
                frag = m.group(1)
                low = frag.lower()
                if low.endswith(_HARVEST_ASSET_SUFFIXES) or "/" not in frag:
                    continue
                if _LOGIN_KW_RE.search(frag):
                    rel_auth.append(("login", frag))
                elif _REG_KW_RE.search(frag):
                    rel_auth.append(("register", frag))
                # Any relative api/rest/vN resource route (for BOLA / mass-assign /
                # NoSQL), not just auth.
                if _REL_API_RE.search(frag) and frag not in _seen_rel_api:
                    _seen_rel_api.add(frag)
                    rel_api.append(frag)
        # Auth-fronting bases first, then the rest; bounded.
        bases.sort(key=lambda b: 0 if b in _AUTH_BASE_HINTS else 1)
        bases = bases[:8]
        for cat, frag in rel_auth:
            candidates = ["/" + frag.lstrip("/")] + [f"/{b}/{frag.lstrip('/')}" for b in bases]
            for c in candidates:
                c = re.sub(r"/{2,}", "/", c).rstrip("/") or c
                if cat == "login" and c not in seen_l:
                    seen_l.add(c)
                    login.append(c)
                elif cat == "register" and c not in seen_r:
                    seen_r.add(c)
                    reg.append(c)
        # Synthesize service-prefixed RESOURCE routes (rooted + per-base) so the
        # downstream probes (BOLA/mass-assign/NoSQL) receive e.g.
        # /identity/api/v2/vehicle, /workshop/api/shop/orders — the microservice
        # analog of the auth synthesis above. Convention-based (bases × routes).
        for frag in rel_api[:80]:
            for c in ["/" + frag.lstrip("/")] + [f"/{b}/{frag.lstrip('/')}" for b in bases]:
                c = re.sub(r"/{2,}", "/", c).rstrip("/")
                if c and c not in seen_a:
                    seen_a.add(c)
                    api.append(c)
        reg = reg[:max_each * 3]
        login = login[:max_each * 3]
        api = api[:400]
        _lg.info("harvest(%s) js_bodies=%d register=%s login=%s api=%d",
                 base, len(bodies) - 1, reg[:5], login[:5], len(api))
    except Exception as _he:
        _lg.debug("harvest(%s) failed: %s", base, _he)
    _harvested_auth_paths[base] = (reg, login)
    _harvested_api_paths[base] = api
    return reg, login


def _merged_register_paths(base: str, timeout_s: int) -> list[str]:
    """Harvested register candidates first, then the static seed list (deduped)."""
    harv, _ = _harvest_js_auth_endpoints(base, timeout_s=min(timeout_s, 6))
    return list(dict.fromkeys(harv + list(_API_REGISTER_PATHS)))


def _merged_login_paths(base: str, timeout_s: int) -> list[str]:
    """Harvested login candidates first, then the static seed list (deduped)."""
    _, harv = _harvest_js_auth_endpoints(base, timeout_s=min(timeout_s, 6))
    return list(dict.fromkeys(harv + list(_API_LOGIN_PATHS)))


def get_harvested_auth_urls(base_url: str) -> tuple[list[str], list[str]]:
    """Absolute (register_urls, login_urls) harvested from the target's JS for this
    base, in the order they were found. Reads the per-base harvest cache populated
    during `try_self_register`/`try_api_*` — it does NOT trigger a fresh fetch, so it
    is safe to call right after a self-registration attempt and returns ([], []) if
    nothing was harvested. These are the REAL routes the app's own bundle names (e.g.
    OWASP Juice Shop's ``/api/Users`` + ``/rest/user/login``), which the static seed
    lists miss. The caller persists them into discovery so downstream auth-aware tiers
    (SQLi-on-login, IDOR) target the route self-registration actually proved works,
    instead of burning their budget on generic 404 guesses."""
    base = base_url.rstrip("/")
    cached = _harvested_auth_paths.get(base)
    if not cached:
        return [], []
    reg_paths, login_paths = cached
    reg_urls = [base + p for p in reg_paths]
    login_urls = [base + p for p in login_paths]
    return reg_urls, login_urls


def get_harvested_api_paths(base_url: str, *, timeout_s: int = 6) -> list[str]:
    """Absolute API/REST URLs harvested from the target's JS bundle for this base.

    Unlike `get_harvested_auth_urls` (cache-only), this TRIGGERS a harvest if the
    base has not been mined yet, so discovery can seed the app's own route strings
    deterministically every run. These are the SAME source that reveals
    `/rest/user/login` — extended to every `/api/` and `/rest/` route the bundle
    names (`/rest/products/search`, `/rest/products/reviews`, `/rest/memories`,
    `/api/<Model>`, …). Seeding them removes the run-to-run coverage variance where
    NoSQL / search-SQLi / memories were probed only when the live crawl happened
    to find them. Best-effort; returns [] when nothing could be harvested."""
    base = base_url.rstrip("/")
    if base not in _harvested_api_paths:
        try:
            _harvest_js_auth_endpoints(base, timeout_s=min(timeout_s, 6))
        except Exception:
            return []
    return [base + p for p in _harvested_api_paths.get(base, [])]


def try_api_register(base_url: str, *, timeout_s: int = 10
                     ) -> tuple[str, str, str] | None:
    """Attempt JSON API registration + login (modern SPA pattern).

    Probes common API register endpoints with JSON payloads, then logs in
    via API login endpoints to obtain a bearer token / session cookie.
    Returns (login_url, username, password) on success, None on failure.
    """
    import secrets
    import logging as _lm
    _lg = _lm.getLogger("vapt.web_login")
    try:
        import requests as _req
    except Exception:
        return None

    username = f"vapttest{secrets.token_hex(4)}"
    password = f"VaptT3st!{secrets.token_hex(4)}"
    email = f"{username}@test.local"
    base = base_url.rstrip("/")

    # A throwaway phone number for APIs that require one at sign-up (e.g. OWASP
    # crAPI's /identity/api/auth/signup rejects a blank `number`). Random-ish so
    # repeat runs don't collide on a unique-phone constraint.
    phone = "9" + secrets.token_hex(5)[:9]
    _reg_payloads = [
        {"username": username, "email": email, "password": password},
        {"username": username, "email": email, "password": password,
         "password_confirmation": password},
        {"name": username, "email": email, "password": password},
        # crAPI-style: name + email + phone number + password.
        {"name": username, "email": email, "number": phone, "password": password},
        {"name": username, "email": email, "phone": phone, "password": password},
        {"name": username, "email": email, "password": password,
         "workspaceName": f"ws_{username}"},
        {"email": email, "password": password},
        {"username": username, "password": password},
        {"email": email, "password": password,
         "firstName": "Test", "lastName": "User"},
    ]

    sess = _req.Session()
    registered = False
    _reg_url = ""
    _reg_token = ""
    for path in _merged_register_paths(base, timeout_s):
        url = base + path
        for payload in _reg_payloads:
            try:
                r = sess.post(url, json=payload, timeout=timeout_s,
                              verify=False, allow_redirects=True)
            except Exception:
                continue
            ct = r.headers.get("content-type", "")
            if r.status_code in (200, 201) and "json" in ct:
                registered = True
                _reg_url = url
                try:
                    _reg_token = _extract_bearer(r.json())
                except Exception:
                    pass
                _lg.info("api_register(%s) OK status=%d payload_keys=%s token=%s",
                         url, r.status_code, list(payload.keys()),
                         bool(_reg_token))
                break
            if r.status_code in (200, 201) and "html" in ct:
                continue
            if r.status_code == 422 or r.status_code == 400:
                body_text = r.text[:500].lower()
                if "already" in body_text:
                    registered = True
                    _reg_url = url
                    break
        if registered:
            break

    if not registered:
        _lg.info("api_register(%s) no endpoint accepted registration", base)
        return None

    if _reg_token:
        _lg.info("api_register(%s) got token from registration response", _reg_url)
        _cached_api_tokens[email] = _reg_token
        _cached_api_tokens[username] = _reg_token
        return _reg_url, email, password

    login_result = try_api_login(base, username, password, timeout_s=timeout_s)
    if login_result:
        return login_result
    login_result = try_api_login(base, email, password, timeout_s=timeout_s)
    return login_result


def try_api_login(base_url: str, username: str, password: str,
                  *, timeout_s: int = 10) -> tuple[str, str, str] | None:
    """Try JSON API login endpoints. Returns (login_url, username, password)
    on success (the cookie/token is obtained separately by the caller)."""
    import logging as _lm
    _lg = _lm.getLogger("vapt.web_login")
    try:
        import requests as _req
    except Exception:
        return None

    base = base_url.rstrip("/")
    _login_payloads = [
        {"email": username, "password": password},
        {"username": username, "password": password},
        {"login": username, "password": password},
    ]

    for path in _merged_login_paths(base, timeout_s):
        url = base + path
        for payload in _login_payloads:
            try:
                r = _req.post(url, json=payload, timeout=timeout_s,
                              verify=False, allow_redirects=True)
            except Exception:
                continue
            _lg.debug("api_login(%s) status=%d keys=%s", url, r.status_code,
                      list(payload.keys()))
            if r.status_code not in (200, 201):
                continue
            ct = r.headers.get("content-type", "")
            if "json" in ct:
                try:
                    body = r.json()
                except Exception:
                    continue
                tk = _extract_bearer(body)
                if tk:
                    _lg.info("api_login(%s) OK bearer via %s", url, path)
                    return url, username, password
            cookies = r.cookies
            if cookies and any(c.value for c in cookies):
                _lg.info("api_login(%s) OK session-cookie via %s", url, path)
                return url, username, password
    return None


def obtain_api_bearer_cookie(login_url: str, username: str, password: str,
                             *, timeout_s: int = 10) -> str | None:
    """POST JSON credentials to an API login endpoint and return a bearer
    cookie string ('Authorization=Bearer <token>') or session cookie string.
    Returns None on failure."""
    cached = _cached_api_tokens.get(username)
    if cached:
        return f"Authorization=Bearer {cached}"
    try:
        import requests as _req
    except Exception:
        return None
    _login_payloads = [
        {"email": username, "password": password},
        {"username": username, "password": password},
        {"login": username, "password": password},
    ]
    for payload in _login_payloads:
        try:
            r = _req.post(login_url, json=payload, timeout=timeout_s,
                          verify=False, allow_redirects=True)
        except Exception:
            continue
        if r.status_code not in (200, 201):
            continue
        ct = r.headers.get("content-type", "")
        if "json" in ct:
            try:
                body = r.json()
            except Exception:
                continue
            tk = _extract_bearer(body)
            if tk:
                return f"Authorization=Bearer {tk}"
        cookies = r.cookies
        if cookies:
            parts = [f"{c.name}={c.value}" for c in cookies
                     if c.name and c.value is not None]
            if parts:
                return "; ".join(parts)
    # Fallback: try standard API login paths from the base URL
    from urllib.parse import urlparse as _up_bearer
    _p = _up_bearer(login_url)
    _base = f"{_p.scheme}://{_p.netloc}" if _p.scheme else login_url.rstrip("/")
    for _lpath in _merged_login_paths(_base, timeout_s):
        _lurl = _base.rstrip("/") + _lpath
        if _lurl == login_url:
            continue
        for payload in _login_payloads:
            try:
                r = _req.post(_lurl, json=payload, timeout=timeout_s,
                              verify=False, allow_redirects=True)
            except Exception:
                continue
            if r.status_code not in (200, 201):
                continue
            ct = r.headers.get("content-type", "")
            if "json" in ct:
                try:
                    body = r.json()
                except Exception:
                    continue
                tk = _extract_bearer(body)
                if tk:
                    return f"Authorization=Bearer {tk}"
            cookies = r.cookies
            if cookies:
                parts = [f"{c.name}={c.value}" for c in cookies
                         if c.name and c.value is not None]
                if parts:
                    return "; ".join(parts)
    return None


def probe_registration_ssti(base_url: str, reg_urls: list[str] | None = None,
                            *, timeout_s: int = 10) -> dict | None:
    """Walk the registration flow injecting a canary template expression
    into every text field.  Check each subsequent page for the rendered
    result.  Returns a dict describing the finding on success, None if
    no SSTI detected.

    Works for multi-step flows where the injection point (step N) and
    the rendering point (step N+k) are different URLs — a pattern that
    single-request tools like sstimap cannot detect.
    """
    import secrets
    try:
        import requests as _req
    except Exception:
        return None

    # Canary payloads for different template engines.
    # Django: {% widthratio A 1 B %} renders A*B (math via {{}} is invalid).
    # Jinja2/Twig: {{A*B}} renders the product directly.
    _canaries = [
        ("{% widthratio 7 1 7 %}", "49", "django"),
        ("{{" + "83*97" + "}}", "8051", "jinja2"),
    ]
    base = base_url.rstrip("/")

    urls = list(reg_urls or _last_registration_urls)
    if not urls:
        return None

    for canary_expr, canary_result, engine_hint in _canaries:
        for reg_url in urls:
            try:
                sess = _req.Session()
                r = sess.get(reg_url, timeout=timeout_s,
                             allow_redirects=True)
                if r.status_code != 200:
                    continue
                current_url = r.url
                current_html = r.text
                injection_url = ""

                for step in range(6):
                    if step == 0:
                        form_result = _detect_register_form(
                            current_html, current_url)
                    else:
                        form_result = _detect_any_form(
                            current_html, current_url)
                    if not form_result:
                        break
                    action, fields = form_result

                    data: dict[str, str] = {}
                    injected = False
                    for name, ftype in fields.items():
                        if ftype == "hidden":
                            vm = re.search(
                                rf'name="{re.escape(name)}"'
                                rf'[^>]*value="([^"]*)"',
                                current_html, re.I)
                            data[name] = vm.group(1) if vm else ""
                        elif ftype in ("text", "textarea"):
                            data[name] = canary_expr
                            injected = True
                        elif ftype == "email":
                            rnd = secrets.token_hex(4)
                            data[name] = f"ssti{rnd}@test.local"
                        elif ftype == "password":
                            data[name] = (
                                f"VaptT3st!{secrets.token_hex(4)}")
                        elif ftype in ("checkbox", "radio"):
                            data[name] = "on"
                        elif ftype == "select":
                            opts = re.findall(
                                r'<option[^>]*value="([^"]*)"',
                                current_html, re.I)
                            data[name] = opts[0] if opts else "1"
                        else:
                            data[name] = "1"

                    if injected and not injection_url:
                        injection_url = action

                    try:
                        resp = sess.post(action, data=data,
                                         timeout=timeout_s,
                                         allow_redirects=True)
                    except Exception:
                        break

                    body = resp.text or ""
                    if (canary_result in body
                            and canary_expr not in body):
                        return {
                            "confirmed": True,
                            "vuln": "ssti",
                            "injection_url": injection_url or action,
                            "render_url": resp.url,
                            "engine_hint": engine_hint,
                            "canary": (f"{canary_expr}"
                                       f"={canary_result}"),
                        }

                    if resp.status_code not in (200, 201, 302, 303):
                        break
                    if resp.url != current_url:
                        current_url = resp.url
                        current_html = resp.text
                        continue
                    break
            except Exception:
                continue
    return None
