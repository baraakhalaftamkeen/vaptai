"""Tool registry + safe argv builders (plan §7).

The model picks a tool_id and typed args. A trusted adapter builds an argv array with
shell execution disabled; free-form command strings are never exposed. Each spec maps
to a policy class so the registry and policy engine agree on risk.
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

from vapt_domain.enums import AgentRole, PolicyClass

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")

# User-Agent rotation pool — realistic browser UAs to avoid trivial bot fingerprinting
# behind WAFs. When WAF is detected, web tools cycle through these instead of their
# default scanner UA. Static pool (no dynamic fetch) so the build is deterministic.
_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]
_ua_counter = 0


def _rotating_ua() -> str:
    """Return a rotating User-Agent from the pool."""
    global _ua_counter
    ua = _UA_POOL[_ua_counter % len(_UA_POOL)]
    _ua_counter += 1
    return ua


def _waf_detected_for_target(target: str) -> bool:
    """Check Redis for WAF detection flag on this target host. Used at argv-build time
    to inject WAF-evasion flags (payload encoding, UA rotation, lower rate limits).
    Fail-open: returns False if Redis is unreachable."""
    try:
        import redis as _redis
        c = _redis.Redis.from_url(
            os.environ.get("VAPT_REDIS_URL", "redis://localhost:6379/0"),
            socket_timeout=1,
        )
        return bool(c.get("vapt:waf:" + target.lower()))
    except Exception:
        return False


def _reject_option_like(value: str) -> None:
    if value.startswith("-"):
        raise ValueError(f"option-like value rejected: {value!r}")


def _web_login_cookie() -> str:
    """The authenticated-session Cookie value to inject into web tools' requests.
    Preferred source is the Redis slot keyed by VAPT_RUN_ID (TTL-bounded, cleared when
    the webvuln phase ends); the VAPT_WEB_LOGIN_COOKIE env is kept as a fallback so
    offline tests still work. We validate the shape so a stray newline or option-like
    prefix can't poison the argv."""
    import os as _os
    c = ""
    run_id = _os.environ.get("VAPT_RUN_ID", "").strip()
    if run_id:
        try:
            import redis as _redis
            _r = _redis.Redis.from_url(
                _os.environ.get("VAPT_REDIS_URL", "redis://localhost:6379/0"),
                socket_timeout=3,
            )
            raw = _r.get(f"vapt:webcookie:{run_id}")
            if raw:
                c = raw.decode() if isinstance(raw, bytes) else str(raw)
        except Exception:
            c = ""
    if not c:
        c = _os.environ.get("VAPT_WEB_LOGIN_COOKIE", "").strip()
    c = c.strip()
    if not c:
        return ""
    if any(ch in c for ch in ("\r", "\n", "\x00")):
        return ""
    if c.startswith("-"):
        return ""
    return c


def _web_login_credentials() -> tuple[str, str] | None:
    """Operator-supplied web credentials (user, password) for the current run.
    Pulled from the Redis JSON blob the API router stashed under VAPT_RUN_ID (same
    key schema as web_credentials.set_web_credentials: "vapt:webcreds:<run_id>" ->
    {"u": username, "p": password}). None if the operator didn't supply any. Used
    by wapiti's native --form-* login as a fallback when the Python-side session
    cookie didn't come through — wapiti then does its own POST to the login URL.
    Credentials never cross argv for the orchestrator's log/digest; this helper
    reads them only at tool-builder time."""
    import os as _os
    import json as _json
    run_id = _os.environ.get("VAPT_RUN_ID", "").strip()
    if not run_id:
        return None
    try:
        import redis as _redis
        _r = _redis.Redis.from_url(
            _os.environ.get("VAPT_REDIS_URL", "redis://localhost:6379/0"),
            socket_timeout=3,
        )
        raw = _r.get(f"vapt:webcreds:{run_id}")
        if not raw:
            return None
        d = _json.loads(raw if isinstance(raw, (bytes, str)) else str(raw))
        u = str(d.get("u", "")).strip()
        p = str(d.get("p", "")).strip()
        if not (u and p):
            return None
        # Reject anything that would poison argv (newlines, option-like prefix).
        if any(ch in u + p for ch in ("\r", "\n", "\x00")):
            return None
        if u.startswith("-") or p.startswith("-"):
            return None
        return (u, p)
    except Exception:
        return None


def _domain_credentials() -> tuple[str, str, str] | None:
    """Domain credentials for the current run (AD gray-box). Returns (domain, username,
    password) or None. Same Redis pattern as web credentials."""
    import os as _os
    import json as _json
    run_id = _os.environ.get("VAPT_RUN_ID", "").strip()
    if not run_id:
        return None
    try:
        import redis as _redis
        _r = _redis.Redis.from_url(
            _os.environ.get("VAPT_REDIS_URL", "redis://localhost:6379/0"),
            socket_timeout=3,
        )
        raw = _r.get(f"vapt:domaincreds:{run_id}")
        if not raw:
            return None
        d = _json.loads(raw if isinstance(raw, (bytes, str)) else str(raw))
        dom = str(d.get("d", "")).strip()
        u = str(d.get("u", "")).strip()
        p = str(d.get("p", "")).strip()
        if not (dom and u and p):
            return None
        if any(ch in dom + u + p for ch in ("\r", "\n", "\x00")):
            return None
        if any(v.startswith("-") for v in (dom, u, p)):
            return None
        return (dom, u, p)
    except Exception:
        return None


def _valid_host(host: str) -> str:
    _reject_option_like(host)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        raise ValueError(f"invalid host/target: {host!r}")
    return host


@dataclass
class ToolSpec:
    id: str
    version: str
    policy_class: PolicyClass
    allowed_agents: list[AgentRole]
    supported_modes: list[str]
    build_argv: Callable[[dict], list[str]]
    timeout_s: int = 120
    description: str = ""
    # Exit codes that mean "ran successfully". Some scanners use a non-zero exit to
    # signal that they FOUND something (e.g. zap-baseline.py: 1=FAIL, 2=WARN) rather
    # than to signal an error — for those, the extra codes belong here so a run with
    # findings isn't mistaken for a failed run and silently dropped.
    ok_exit_codes: tuple[int, ...] = (0,)
    # "network" tools act on an in-scope host/URL (scope = domains/CIDRs).
    # "local" tools act on the engagement's own uploaded source bundle in the run
    # workspace; their scope is the bundle, not a host, so the harness treats them as
    # in-scope-by-workspace rather than checking domain/CIDR membership.
    target_kind: str = "network"


def _build_httpx(args: dict) -> list[str]:
    # ProjectDiscovery's httpx. Its binary name collides with the Python `httpx`
    # library's CLI, which may shadow it on PATH (e.g. inside an activated venv), so the
    # binary is overridable: set VAPT_HTTPX_BIN to the ProjectDiscovery httpx path.
    binary = os.environ.get("VAPT_HTTPX_BIN", "httpx")
    target = _valid_host(str(args["target"]))
    # Optional explicit port (for probing a service nmap discovered on a non-standard
    # port). Validated as digits only, then appended host:port — never shell-interpolated.
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        target = f"{target}:{p}"
    # -no-color keeps ANSI escapes out of the captured output (they'd otherwise end up
    # in finding titles).
    # Capture status + title + Server header + Wappalyzer tech-detect. Server banner and the
    # tech list are the inputs the webvuln phase uses later to pick the right SSTI engine
    # (e.g. Werkzeug / Flask → Jinja2) without hardcoding; absent them, SSTI falls back to
    # sstimap's full engine probe.
    argv = [binary, "-silent", "-no-color", "-status-code", "-title",
            "-server", "-tech-detect", "-u", target]
    if args.get("follow_redirects"):
        argv.append("-follow-redirects")
    eh = str(args.get("extra_headers", "")).strip()
    if eh:
        for hdr in eh.split("\n"):
            hdr = hdr.strip()
            if hdr and ":" in hdr:
                argv += ["-H", hdr]
    return argv


def _build_dns(args: dict) -> list[str]:
    # P0 passive local DNS resolution; does not authorize probing.
    # Binary overridable (ProjectDiscovery dnsx) so the worker can point at an explicit
    # path regardless of what's on PATH — same pattern as httpx.
    binary = os.environ.get("VAPT_DNSX_BIN", "dnsx")
    target = _valid_host(str(args["target"]))
    return [binary, "-silent", "-a", "-resp", "-d", target]


def _bounded_ports(args: dict) -> str:
    """Validate a ports spec: digits, commas and single hyphens only (e.g. 80,443,8000-8100)."""
    ports = str(args.get("ports", "80,443"))
    if not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*", ports):
        raise ValueError(f"invalid ports spec: {ports!r}")
    return ports


def _build_nmap(args: dict) -> list[str]:
    # P1 bounded service discovery WITH version detection (-sV), so each open service
    # reports its software + version (e.g. "Microsoft IIS httpd 10.0"), not just the
    # default port name. -sV only probes ports found open, so the cost scales with the
    # number of services, not the port range. Fixed timing, TCP connect (non-privileged).
    target = _valid_host(str(args["target"]))
    ports = _bounded_ports(args)
    argv = ["nmap", "-sT", "-sV", "-Pn", "-T3", "-p", ports, "-oX", "-", target]
    rps = int(args.get("rate_limit_rps", 0))
    if rps > 0:
        argv.insert(-1, "--max-rate")
        argv.insert(-1, str(rps))
    return argv


# Fixed, SAFE NSE discovery scripts for Windows service posture. Not model-controllable:
# the scan agent chooses the tool + ports, never the scripts, so no intrusive/exploit
# category can be smuggled in.
_NSE_SCRIPTS = "smb2-security-mode,smb-security-mode,smb-os-discovery,rdp-ntlm-info,nbstat"


def _build_host_scripts(args: dict) -> list[str]:
    # Bounded NSE host scripting on discovered Windows service ports (safe discovery
    # category only). Fixed timing, TCP connect, no privileged scan types.
    target = _valid_host(str(args["target"]))
    ports = _bounded_ports(args)
    return ["nmap", "-sT", "-Pn", "-T3", "-p", ports, "--script", _NSE_SCRIPTS, "-oX", "-", target]


# Windows vulnerability DETECTION scripts — safe checks only (they fingerprint the vuln,
# they do NOT exploit or risk crashing the host). smb-vuln-ms17-010 (EternalBlue) is the
# canonical safe one. Crash-risky scripts (smb-vuln-ms08-067, rdp-vuln-ms12-020, DoS
# checks) are intentionally EXCLUDED — silently crashing a target is not acceptable even
# with approval; they'd need a separate, explicitly-aggressive profile.
_WIN_VULN_SCRIPTS = "smb-vuln-ms17-010"

# Aggressive Windows vuln checks that CAN crash the target (DoS/intrusive category). Only
# runs when the engagement authorized P2 intrusive actions AND a human approves it — the
# operator explicitly accepts the crash risk. Never automatic.
_WIN_VULN_AGGRESSIVE_SCRIPTS = "smb-vuln-ms08-067,rdp-vuln-ms12-020"


def _build_win_vuln(args: dict) -> list[str]:
    target = _valid_host(str(args["target"]))
    ports = _bounded_ports(args)
    return ["nmap", "-sT", "-Pn", "-T3", "-p", ports, "--script", _WIN_VULN_SCRIPTS, "-oX", "-", target]


def _build_win_vuln_aggressive(args: dict) -> list[str]:
    target = _valid_host(str(args["target"]))
    ports = _bounded_ports(args)
    return ["nmap", "-sT", "-Pn", "-T3", "-p", ports,
            "--script", _WIN_VULN_AGGRESSIVE_SCRIPTS, "-oX", "-", target]


def _build_nmap_vuln(args: dict) -> list[str]:
    # Service→CVE matching: version detection (-sV) + the nmap `vulners` script, which
    # maps detected service versions to known CVEs with CVSS scores. Bounded ports, fixed
    # timing, TCP connect (non-privileged). Version detection is low-impact (P1).
    target = _valid_host(str(args["target"]))
    ports = _bounded_ports(args)
    return ["nmap", "-sT", "-sV", "-Pn", "-T3", "-p", ports,
            "--script", "vulners", "-oX", "-", target]


def _build_nuclei(args: dict) -> list[str]:
    # Severity-bounded template scan. Default profile is non-intrusive (info/low/medium);
    # the intrusive profile is classified P2 via a separate spec below.
    target = _valid_host(str(args["target"]))
    sev = str(args.get("severity", "info,low,medium"))
    if not re.fullmatch(r"(info|low|medium|high|critical)(?:,(info|low|medium|high|critical))*", sev):
        raise ValueError(f"invalid severity set: {sev!r}")
    # Optional scheme/port so an active (P2) scan can target a web app on a non-standard
    # port (e.g. http://host:5000) instead of a hardcoded https/443. Backward compatible:
    # with neither supplied it stays https://<target>, exactly as before.
    scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
    url = f"{scheme}://{target}"
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        url = f"{scheme}://{target}:{p}"
    argv = ["nuclei", "-silent", "-no-color", "-follow-host-redirects",
            "-pt", "http,javascript",
            "-severity", sev]
    tid = str(args.get("template_id", "")).strip()
    if tid and re.fullmatch(r"[\w:/-]+(?:,[\w:/-]+)*", tid):
        argv += ["-id", tid]
    rps = int(args.get("rate_limit_rps", 0))
    if rps > 0:
        argv += ["-rl", str(rps)]
    burst = int(args.get("rate_limit_burst", 0))
    if burst > 0:
        argv += ["-bs", str(burst)]
    # WAF-evasion: when a WAF is detected, inject payload encoding and UA rotation
    # to reduce signature-based blocking. nuclei supports -payload-encoding for
    # URL/base64/hex encoding of payloads, and -H for custom headers.
    if _waf_detected_for_target(target):
        if not rps:
            argv += ["-rl", "5"]
        if not burst:
            argv += ["-bs", "3"]
        argv += ["-H", f"User-Agent: {_rotating_ua()}"]
    # Extra headers (e.g. Host override for origin-IP-targeted scans)
    eh = str(args.get("extra_headers", "")).strip()
    if eh:
        for hdr in eh.split("\n"):
            hdr = hdr.strip()
            if hdr and ":" in hdr:
                argv += ["-H", hdr]
    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]
    # Optional multi-port fan-out: scan the same host on several ports in one run
    # (single ports only, no ranges). Used by the origin pivot to point nuclei's
    # panel/CVE templates at management ports (Webmin:10000, Usermin:20000, …) that a
    # single https://host target would never reach. Backward compatible: with no
    # `ports` it stays the single `url` built above. Uses the chosen scheme for every
    # port (panels are overwhelmingly TLS); plain-http-only panels are still covered by
    # service_audit's fingerprinter.
    ports_spec = str(args.get("ports", "")).strip()
    if ports_spec:
        if not re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", ports_spec):
            raise ValueError(f"invalid nuclei ports spec: {ports_spec!r}")
        urls = [f"{scheme}://{target}:{p}" for p in ports_spec.split(",")
                if 0 < int(p) < 65536]
        for u in (urls or [url]):
            argv += ["-u", u]
    else:
        argv += ["-u", url]
    return argv


def _build_nuclei_dast(args: dict) -> list[str]:
    """Nuclei DAST fuzzing. Unlike the template scan, this fuzzes the QUERY PARAMETERS of the
    URLs it is given — so it only finds injection (XSS/LFI/SSRF/open-redirect/SSTI/XXE) on
    parameters it can see. webvuln hands it `seeds`: the parameterised URLs that discovery
    (katana/feroxbuster/arjun) surfaced; each becomes a `-u` target so one run fuzzes the whole
    discovered param surface. With no seeds it falls back to fuzzing the base URL. argv-only +
    validated, same contract as every other builder."""
    binary = os.environ.get("VAPT_NUCLEI_BIN", "nuclei")
    target = _valid_host(str(args["target"]))
    sev = str(args.get("severity", "low,medium,high,critical"))
    if not re.fullmatch(r"(info|low|medium|high|critical)(?:,(info|low|medium|high|critical))*", sev):
        raise ValueError(f"invalid severity set: {sev!r}")
    scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
    base = f"{scheme}://{target}"
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        base = f"{scheme}://{target}:{p}"
    # Only in-scope http(s) seed URLs for THIS host; reject option-like tokens. Bounded so the
    # argv (and the scan) stays sane on a large discovered surface.
    targets: list[str] = []
    _raw_seeds = args.get("seeds") or []
    if isinstance(_raw_seeds, str):
        _raw_seeds = [u.strip() for u in _raw_seeds.split(",") if u.strip()]
    for s in _raw_seeds:
        s = str(s).strip()
        if not s.lower().startswith(("http://", "https://")):
            continue
        _reject_option_like(s)
        if urlparse(s).hostname != target:
            continue
        if s not in targets:
            targets.append(s)
        if len(targets) >= 25:
            break
    # -dast enables fuzzing templates in current nuclei (the old -fuzz flag is
    # deprecated and -fuzzing-templates is NOT a valid flag — it caused exit code 2
    # on DineHub runs). -dast alone runs the full fuzzing library on seed URLs
    # (SQLi/XSS/SSTI/LFI/SSRF/open-redirect/header injection).
    argv = [binary, "-dast", "-silent", "-no-color", "-severity", sev]
    rps = int(args.get("rate_limit_rps", 0))
    if rps > 0:
        argv += ["-rl", str(rps)]
    burst = int(args.get("rate_limit_burst", 0))
    if burst > 0:
        argv += ["-bs", str(burst)]
    # WAF-evasion: same as _build_nuclei — lower rate + rotate UA when WAF is detected
    if _waf_detected_for_target(target):
        if not rps:
            argv += ["-rl", "5"]
        if not burst:
            argv += ["-bs", "3"]
        argv += ["-H", f"User-Agent: {_rotating_ua()}"]
    eh = str(args.get("extra_headers", "")).strip()
    if eh:
        for hdr in eh.split("\n"):
            hdr = hdr.strip()
            if hdr and ":" in hdr:
                argv += ["-H", hdr]
    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]
    for u in (targets or [base]):
        argv += ["-u", u]
    return argv


def _build_wapiti(args: dict) -> list[str]:
    """Active web-app scan. Built-in (not a plain catalog template) so webvuln can hand it
    the endpoints the bare-root crawl would never reach: `seeds` (extra --start entry-point
    URLs, e.g. unlinked routes discovered by the crawl or supplied by the operator) plus an
    optional crawl `depth` and `modules` set. Scheme/port aware; JSON report on stdout so the
    findings are parsed. argv-only + validated, same contract as every other builder."""
    target = _valid_host(str(args["target"]))
    scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
    url = f"{scheme}://{target}"
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        url = f"{scheme}://{target}:{p}"
    argv = ["wapiti", "-u", url, "--flush-session", "-f", "json", "-o", "/dev/stdout"]
    # Explicit module set — wapiti3's "used by default" is narrow (exec/file/sql/xss/
    # ssrf/upload/redirect/ssl/permanentxss) and silently SKIPS high-value classes we
    # need: csrf, xxe, crlf, timesql, backup, takeover. The caller can override via
    # `modules` arg; otherwise we force the expanded set. brute_login_form and
    # shellshock intentionally excluded (brute: account lockouts; shellshock: ancient).
    # Verified against wapiti 3.3.2 --list-modules — invalid names here crash wapiti
    # with exit=2 and NO findings get reported (regression on 2026-10-21).
    modules = str(args.get("modules", "")).strip() or (
        "exec,file,permanentxss,redirect,sql,ssrf,upload,xss,ssl,"
        "csrf,xxe,crlf,backup,timesql,takeover,wapp,methods"
    )
    if not re.fullmatch(r"[a-z0-9_]+(?:,[a-z0-9_]+)*", modules):
        raise ValueError(f"invalid wapiti modules: {modules!r}")
    argv += ["-m", modules]
    # Optional crawl depth (1-2 digits).
    depth = args.get("depth")
    if depth is not None and str(depth) != "":
        if not re.fullmatch(r"\d{1,2}", str(depth)):
            raise ValueError(f"invalid depth: {depth!r}")
        argv += ["-d", str(depth)]
    # Seed extra entry-point URLs. Each must be an in-scope http(s) URL for THIS base host;
    # anything option-like or off-host is rejected (the caller also pre-filters by host).
    # The LLM sometimes passes seeds as a comma-separated string instead of a list.
    _raw_seeds = args.get("seeds") or []
    if isinstance(_raw_seeds, str):
        _raw_seeds = [u.strip() for u in _raw_seeds.split(",") if u.strip()]
    for s in _raw_seeds:
        s = str(s).strip()
        if not s.lower().startswith(("http://", "https://")):
            continue
        _reject_option_like(s)
        if urlparse(s).hostname != target:
            continue
        argv += ["--start", s]
    # Exclude logout/signout URLs so wapiti's own crawler doesn't follow a /logout link
    # and destroy the authenticated session cookie mid-scan.
    # Wapiti's -x accepts simple URL substrings, NOT regex.
    for _seg in ("logout", "signout", "sign-out", "sign_out", "log-out", "log_out"):
        argv += ["-x", f"http://{target}/{_seg}"]
        argv += ["-x", f"https://{target}/{_seg}"]
        argv += ["-x", f"http://{target}/auth/{_seg}"]
        argv += ["-x", f"https://{target}/auth/{_seg}"]
    # Hard runtime caps. Prior fully-authenticated runs on DineHub hit the 10-minute
    # subprocess timeout AT port=5000 even with --max-scan-time 300 set — the auth-crawl
    # had surfaced 34 endpoints, each module (17 of them) attacks every endpoint, and
    # one slow module could hang past the overall cap. Two caps work together:
    #   --max-scan-time  — overall wall-clock ceiling for the whole run
    #   --max-attack-time — per-module ceiling (so a stuck module can't eat the budget)
    # The ToolSpec's subprocess timeout is 600s; we aim for self-exit well under that.
    # Operator can override via args["max_scan_time"] / args["max_attack_time"].
    _max_scan = args.get("max_scan_time", 240)
    if _max_scan is not None:
        _ms = str(_max_scan).strip()
        if not re.fullmatch(r"\d{1,5}", _ms) or int(_ms) < 30:
            raise ValueError(f"invalid max_scan_time: {_max_scan!r}")
        argv += ["--max-scan-time", _ms]
    _max_attack = args.get("max_attack_time", 60)
    if _max_attack is not None:
        _ma = str(_max_attack).strip()
        if not re.fullmatch(r"\d{1,5}", _ma) or int(_ma) < 10:
            raise ValueError(f"invalid max_attack_time: {_max_attack!r}")
        argv += ["--max-attack-time", _ma]
    delay_ms = int(args.get("rate_limit_delay_ms", 0))
    if delay_ms > 0:
        argv += ["--wait", str(max(1, delay_ms // 1000))]
    # Authenticated scan: inject session cookie if the webvuln node obtained one.
    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]
    # Native wapiti form-login fallback: when the operator supplied creds + a login_url
    # was discovered during probe/webvuln, pass them to wapiti so it self-authenticates
    # even when the Python-side session cookie above is missing. BUT only when we DON'T
    # already have a cookie — passing BOTH the cookie AND --form-* makes wapiti re-login
    # mid-scan and discover far more routes than the cookie alone would, which is what
    # pushed the port-5000 run past 10 minutes last time. Cookie-only = fast, auth-only
    # = fallback. Wapiti 3.3.2 flags: --form-url + --form-user/--form-password; wapiti
    # auto-detects form fields the same way web_login does. Credentials come from the
    # Redis slot only, never from argv at plan time (which would leak into digest/ledger).
    _login_url = str(args.get("login_url") or "").strip()
    if _login_url and _login_url.lower().startswith(("http://", "https://")) and not _c:
        _reject_option_like(_login_url)
        if urlparse(_login_url).hostname == target:
            _creds = _web_login_credentials()
            if _creds:
                _user, _pw = _creds
                argv += ["--form-url", _login_url,
                         "--form-user", _user,
                         "--form-password", _pw]

    return argv


def _build_arjun(args: dict) -> list[str]:
    """arjun parameter discovery. Takes an explicit endpoint `url` (an in-scope route such as
    http://host:5000/search) so params are found WHERE they live, not just on the site root.
    Falls back to scheme://host[:port] when no url is given. _arjun parses the discovered params
    (from arjun's console output) into parameterised seed URLs for the active scanners. argv-only.

    NOTE: no -oJ — arjun's JSON output does not reliably reach stdout (verified vs 2.2.7); the
    normalizer parses arjun's "Parameters found:" text line instead."""
    binary = os.environ.get("VAPT_ARJUN_BIN", "arjun")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if url:
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError(f"arjun url must be http(s): {url!r}")
        _reject_option_like(url)
        if urlparse(url).hostname != target:
            raise ValueError(f"arjun url off-scope: {url!r}")
    else:
        scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
        url = f"{scheme}://{target}"
        port = args.get("port")
        if port is not None and str(port) != "":
            p = str(port)
            if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
                raise ValueError(f"invalid port: {port!r}")
            url = f"{scheme}://{target}:{p}"
    argv = [binary, "-u", url]
    _c = _web_login_cookie()
    if _c:
        argv += ["--headers", f"Cookie: {_c}"]
    return argv


# sqlmap flags that MUST NEVER appear in a sqli_detect argv. This isn't a safety
# feature of the builder (the builder constructs the argv from a fixed template and
# never accepts a raw flag string); it is a review checklist for anyone editing the
# function below. If a flag that writes to the target, dumps data, executes code, or
# escalates to a shell appears here, the invariant is broken.
_SQLI_DETECT_FORBIDDEN = (
    "--os-shell", "--os-cmd", "--os-pwn", "--os-smbrelay", "--os-bof",
    "--eval", "--sql-shell", "--sql-query",
    "--dump", "--dump-all", "--dbs", "--tables", "--columns", "--schema", "--search",
    "--passwords", "--privileges", "--roles", "--current-user", "--current-db",
    "--file-read", "--file-write", "--file-dest",
    "--udf-inject", "--shared-lib", "--reg-add", "--reg-del",
)


# Headers the LLM may pass through vapt-http-fetch. Whitelist, not blacklist — a safe
# header set we can defend. Content-Type / Accept are needed for API probes;
# X-Forwarded-For / X-Original-URL cover the SSRF-via-header class; a single wildcard
# X-* is permitted so the LLM can set custom test headers without opening every stock
# header (Authorization/Cookie/Host are deliberately NOT in the list — those come from
# the engagement's own cookie slot and the URL host, respectively).
_HTTP_FETCH_HEADER_RE = re.compile(
    r"^(?:Accept|Accept-Encoding|Accept-Language|Content-Type|Referer|"
    r"X-Forwarded-For|X-Forwarded-Host|X-Original-URL|X-Rewrite-URL|"
    r"X-[A-Za-z0-9][A-Za-z0-9\-]{0,32})$"
)


def _build_http_fetch(args: dict) -> list[str]:
    """Bounded curl wrapper the LLM webvuln planner can propose. One request per call,
    scope-checked URL, hardcoded safe flags. The LLM can ask for GET or POST with a body
    and a short list of whitelisted headers; everything else is refused at build time.

    What this builder NEVER emits (defense against prompt-injected argv shaping):
      -o/--output, -K/--config, --no-fail-with-body, -E/--cert, -k/--insecure,
      --proxy, -u/--user, --netrc, --netrc-file, --resolve, --location-trusted,
      --upload-file, --interface, --unix-socket, --connect-to

    args:
      target  — in-scope host (REQUIRED).
      url     — full http(s) URL for the fetch (REQUIRED, must match target host).
      method  — "get" (default) or "post".
      data    — optional POST body ("k=v[&k=v...]"), validated.
      headers — optional list of "Header-Name: value" strings; each name must match
                `_HTTP_FETCH_HEADER_RE`, each value is checked for CRLF/NUL.

    The session cookie from `_web_login_cookie()` is injected automatically — same
    behavior as every other web tool in the registry. The output has a trailing
    `--- http_code:... content_type:... size:...` line that the normalizer parses.
    """
    binary = os.environ.get("VAPT_CURL_BIN", "curl")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"vapt-http-fetch needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"vapt-http-fetch url off-scope: {url!r}")

    method = str(args.get("method", "get")).strip().lower()
    if method not in ("get", "post"):
        raise ValueError(f"invalid vapt-http-fetch method: {method!r}")

    # Hardcoded safe flags. --max-time: 10s wall-clock per call. --max-filesize: 1MB
    # body cap so the normalizer never ingests megabytes. --no-progress-meter: no
    # progress noise on stdout. -A: fixed User-Agent so target logs can attribute the
    # scan. -w: appended format line the normalizer parses for status/content-type.
    argv = [
        binary, "-sS", "--max-time", "10", "--max-filesize", "1048576",
        "--no-progress-meter",
        "-A", "vapt-http-fetch/1.0",
        "-X", method.upper(),
        "-w", "\\n--- http_code:%{http_code} content_type:%{content_type} "
              "size:%{size_download}\\n",
    ]

    # Optional body — same k=v[&k=v]* validator as sqli_detect, no arbitrary payloads.
    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*", data
        ):
            raise ValueError(f"invalid vapt-http-fetch data: {data!r}")
        argv += ["--data-raw", data]
    if method == "post" and not data:
        raise ValueError("vapt-http-fetch method=post requires `data`")

    # Whitelisted headers. Each must be "Name: value" with Name matching the regex and
    # value free of CRLF / NUL (which would otherwise terminate the HTTP request line
    # or inject new headers).
    raw_headers = args.get("headers") or []
    if not isinstance(raw_headers, list):
        raise ValueError("vapt-http-fetch headers must be a list of strings")
    for h in raw_headers:
        if not isinstance(h, str):
            raise ValueError("vapt-http-fetch header entries must be strings")
        _reject_option_like(h)
        if ":" not in h:
            raise ValueError(f"vapt-http-fetch header missing ':': {h!r}")
        name, _, value = h.partition(":")
        name = name.strip()
        value = value.strip()
        if not _HTTP_FETCH_HEADER_RE.fullmatch(name):
            raise ValueError(f"vapt-http-fetch header name not allowed: {name!r}")
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"vapt-http-fetch header value has CR/LF/NUL: {name!r}")
        if len(value) > 1024:
            raise ValueError(f"vapt-http-fetch header value too long: {name!r}")
        argv += ["-H", f"{name}: {value}"]

    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]

    # URL goes last so an operator reading the argv in the ledger immediately sees
    # WHICH URL got hit for a given call.
    argv.append(url)
    return argv


def _build_sqli_detect(args: dict) -> list[str]:
    """sqlmap wrapped as a BOUNDED, non-destructive DETECTION tool — same pattern as
    `ssti_detect` is to `sstimap`. Sends payloads, so P2_INTRUSIVE and SCAN/VALIDATE
    agents only (NEVER the ATTACK agent, which runs full `sqlmap` from the catalog as a
    separate id). Confirms a wapiti SQLi candidate on-target without any exploitation.

    args:
      target — in-scope host (REQUIRED, scope-checked).
      url    — full http(s) URL for the vulnerable endpoint (REQUIRED).
      param  — optional pinned parameter name (uses sqlmap `-p`); dramatically faster
               when wapiti/arjun already named the vector.
      data   — optional POST body ("k=v[&k=v...]"), validated.
      method — "get" (default) or "post" — if "post", requires `data`.
      technique — restricted alphabet "BET"-subset; default "BE" (boolean + error).
                  'S' (stacked) and 'U' (union) and 'T' (time) are permitted on explicit
                  request but default off: stacked can WRITE to the DB, union can crash
                  a misconfigured UNION path, time-based blows the subprocess budget.

    What this builder NEVER emits (see `_SQLI_DETECT_FORBIDDEN`): --os-shell, --os-cmd,
    --eval, --dump, --dump-all, --dbs, --tables, --columns, --schema, --passwords,
    --privileges, --sql-shell, --sql-query, --file-read, --file-write, --udf-inject.
    These are catalog `sqlmap` territory (ATTACK agent only, human-gated playbook).

    Normalizer: `_sqli_detect` in normalize.py parses sqlmap's console output for
    "sqlmap identified the following injection point(s)" and emits a proof-confirmed
    observation (`detail.confirmed = True`), promoting the finding to CONFIRMED via
    `_PROOF_SOURCE_TOOLS`.
    """
    binary = os.environ.get("VAPT_SQLMAP_BIN", "sqlmap")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"sqli_detect needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"sqli_detect url off-scope: {url!r}")

    # Technique set — restricted alphabet. Default BE (boolean + error): fast,
    # in-band, no stacked writes, no time-based delays that would blow the timeout.
    technique = str(args.get("technique", "BE")).strip().upper()
    if not re.fullmatch(r"[BEUST]{1,5}", technique):
        raise ValueError(f"invalid sqli_detect technique: {technique!r}")

    # Level + risk — bounded to [1,3]. Default 1/1 stays conservative on arbitrary
    # endpoints (an unknown route might be UPDATE/DELETE backend where risk >= 3's
    # OR-based payloads could corrupt data). The webvuln orchestrator overrides to
    # level=2 risk=3 ONLY on auth endpoints (login/register), where the backend is
    # a SELECT and OR-based payloads bypass auth without modifying rows.
    try:
        level = int(args.get("level", 1))
    except (TypeError, ValueError) as e:
        raise ValueError(f"invalid sqli_detect level: {args.get('level')!r}") from e
    if not 1 <= level <= 3:
        raise ValueError(f"sqli_detect level must be in [1,3]: {level}")
    try:
        risk = int(args.get("risk", 1))
    except (TypeError, ValueError) as e:
        raise ValueError(f"invalid sqli_detect risk: {args.get('risk')!r}") from e
    if not 1 <= risk <= 3:
        raise ValueError(f"sqli_detect risk must be in [1,3]: {risk}")

    method = str(args.get("method", "")).strip().lower()
    if method and method not in ("get", "post"):
        raise ValueError(f"invalid sqli_detect method: {method!r}")

    # --batch: non-interactive; --flush-session: deterministic fresh session;
    # --level/--risk 1: minimum payload scope; --threads 1: single-threaded (gentle
    # on a dev-server target); --timeout/--retries: bounded; --random-agent: avoid
    # trivial sqlmap UA blocking; --disable-coloring: no ANSI in captured stdout;
    # --output-dir /tmp/vapt-sqlmap: isolated workspace (sqlmap INSISTS on one and
    # creates ~/.local/share/sqlmap by default — we don't want that in the worker's
    # home dir).
    import tempfile as _tempfile
    out_dir = _tempfile.mkdtemp(prefix="vapt-sqlmap-")
    argv = [
        binary, "-u", url,
        "--batch", "--flush-session",
        "--technique", technique,
        "--level", str(level), "--risk", str(risk),
        "--threads", "1",
        "--timeout", "10", "--retries", "1",
        "--random-agent",
        "--disable-coloring",
        "--output-dir", out_dir,
    ]

    # Pinned parameter — speeds detection by 10x+ when the vector is already known.
    param = str(args.get("param", "")).strip()
    if param:
        _reject_option_like(param)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", param):
            raise ValueError(f"invalid sqli_detect param: {param!r}")
        argv += ["-p", param]

    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*", data
        ):
            raise ValueError(f"invalid sqli_detect data: {data!r}")
        argv += ["--data", data]

    if method == "post" and not data:
        raise ValueError("sqli_detect method=post requires `data`")

    _c = _web_login_cookie()
    if _c:
        argv += ["--cookie", _c]

    # Belt-and-braces: assert no forbidden flag crept in. A failing assert here is a
    # bug in this function, caught at tool-build time rather than at runtime.
    for forbidden in _SQLI_DETECT_FORBIDDEN:
        assert forbidden not in argv, f"sqli_detect must never emit {forbidden}"
    return argv


def _build_sstimap(args: dict) -> list[str]:
    """sstimap SSTI detection against a specific in-scope URL — DETECTION ONLY: no --os-cmd,
    no --os-shell, no --eval, no --upload (deliberately NOT exposed). Confirms a template-
    injection candidate (e.g. wapiti's "Reflected XSS" on /admin/announcement is really a
    Jinja/Twig/ERB rendering vector; sstimap proves that by executing a math-expression
    payload and matching the rendered result). P2 intrusive → still human-gated.

    args:
      target  — in-scope host (scope check).
      url     — full http(s) URL for the vulnerable endpoint. Query params are tested; a POST
                body can be supplied via `data` ("name=value&...").
      data    — optional POST body (passed to sstimap -d). Validated as `k=v[&k=v...]`.
    """
    binary = os.environ.get("VAPT_SSTIMAP_BIN", "sstimap")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"sstimap needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"sstimap url off-scope: {url!r}")
    # Group C — multi-param SSTI sweep. --level=1 only tests the ONE param the
    # payload lands on; --level=2 iterates every form/query parameter in turn.
    # DineHub /admin/announcement had the SSTI in `content`, not the first
    # discovered field `name` — level 1 missed it entirely. Level 2 is cheap
    # for a sstimap-detect pass (bounded candidate list + math-expression
    # payload per param) and the common case where the vuln field is just
    # NOT the first one justifies raising the default.
    _lvl = str(args.get("level", "2")).strip()
    if not re.fullmatch(r"[1-5]", _lvl):
        _lvl = "2"
    argv = [binary, "-u", url, "--level", _lvl]
    # Optional engine hint — restricts sstimap to one plugin so it finishes fast on a slow
    # dev server. Validated against sstimap's own plugin names (lowercase ASCII, max 32 ch);
    # the caller only supplies this when `phases.infer_template_engine` returned a mapping
    # from CAPTURED tech data (no hardcoding — nothing to pass means full-engine probe).
    engine = str(args.get("engine", "")).strip()
    if engine:
        _reject_option_like(engine)
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", engine):
            raise ValueError(f"sstimap engine must be an identifier: {engine!r}")
        argv += ["-e", engine]
    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*", data):
            raise ValueError(f"sstimap data must be k=v[&k=v...]: {data!r}")
        argv += ["-d", data]
    # Extra cookies (e.g. CSRF tokens for Django/Rails forms). Each entry is
    # "name=value"; validated the same as the web-login cookie below.
    extra_cookie = str(args.get("cookie", "")).strip()
    if extra_cookie:
        _reject_option_like(extra_cookie)
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+=\S+", extra_cookie):
            raise ValueError(f"sstimap cookie must be name=value: {extra_cookie!r}")
        argv += ["-C", extra_cookie]
    # Authenticated detection via the webvuln session cookie (same mechanism as the other
    # web tools). sstimap uses `-C name=value` (single value, not a cookie file).
    _c = _web_login_cookie()
    if _c:
        argv += ["-C", _c]
    return argv


def _build_zap_baseline(args: dict) -> list[str]:
    # Passive baseline scan only. The active scan is a separate P2 spec.
    # Overridable: a ZAP install (or a docker wrapper) exposing zap-baseline.py.
    binary = os.environ.get("VAPT_ZAP_BASELINE_BIN", "zap-baseline.py")
    target = _valid_host(str(args["target"]))
    return [binary, "-t", f"https://{target}", "-I"]


def _build_testssl(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_TESTSSL_BIN", "testssl.sh")
    target = _valid_host(str(args["target"]))
    return [binary, "--quiet", "--color", "0", f"https://{target}"]


def _valid_source_path(value: str) -> str:
    """Validate a path that the PLATFORM supplies to a local analyzer (the extracted
    bundle dir). Not a model-supplied value — the planner never produces source paths —
    so this guards against option injection and null bytes, and permits an absolute path
    (the extraction root is absolute). Execution is argv-only (shell=False)."""
    _reject_option_like(value)
    if not value or "\x00" in value:
        raise ValueError("invalid source path")
    return value


def _build_semgrep(args: dict) -> list[str]:
    # Static analysis of local source. Reads files only; no network target impact (P0).
    path = _valid_source_path(str(args["path"]))
    config = str(args.get("config", "auto"))
    _reject_option_like(config)
    return ["semgrep", "--json", "--quiet", "--disable-version-check", "--config", config, path]


def _build_gitleaks(args: dict) -> list[str]:
    # Secret scanning of local source. JSON to stdout so the broker captures it.
    path = _valid_source_path(str(args["path"]))
    return [
        "gitleaks", "detect", "--no-git", "--report-format", "json",
        "--report-path", "/dev/stdout", "--exit-code", "0", "--source", path,
    ]


def _build_dep_audit(args: dict) -> list[str]:
    # Dependency/advisory audit via a platform shim that emits normalized JSON.
    path = _valid_source_path(str(args["path"]))
    return ["vapt-dep-audit", path]


_CVE_ARG_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _build_searchsploit(args: dict) -> list[str]:
    # P0 offline Exploit-DB search (local DB, never touches the host -> target_kind=local).
    # JSON output for stable parsing. Accepts a CVE id (--cve) or a bounded keyword query.
    binary = os.environ.get("VAPT_SEARCHSPLOIT_BIN", "searchsploit")
    cve = str(args.get("cve", "")).strip()
    if cve:
        if not _CVE_ARG_RE.fullmatch(cve):
            raise ValueError(f"invalid cve: {cve!r}")
        return [binary, "--cve", cve.upper(), "-j"]
    query = str(args.get("query", "")).strip()
    _reject_option_like(query)
    if not re.fullmatch(r"[A-Za-z0-9 ._/+-]{1,100}", query):
        raise ValueError("invalid searchsploit query")
    return [binary, "-j", query]


def _build_nuclei_cve(args: dict) -> list[str]:
    # P1 targeted template check: does the CVE's nuclei template actually fire on the host?
    binary = os.environ.get("VAPT_NUCLEI_BIN", "nuclei")
    target = _valid_host(str(args["target"]))
    cve = str(args.get("cve", "")).strip()
    if not _CVE_ARG_RE.fullmatch(cve):
        raise ValueError(f"invalid cve: {cve!r}")
    scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
    url = f"{scheme}://{target}"
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        url = f"{scheme}://{target}:{p}"
    return [binary, "-u", url, "-id", cve.lower(), "-silent", "-no-color", "-jsonl"]


def _build_nessus_import(args: dict) -> list[str]:
    # P0: parse an already-exported .nessus file from the run workspace. No scanning.
    binary = os.environ.get("VAPT_NESSUS_BIN", "vapt-nessus-import")
    path = str(args["path"])
    _reject_option_like(path)
    if ".." in path or path.startswith("/"):
        raise ValueError("nessus import path must be a relative workspace path")
    return [binary, path]


def _build_tenable(args: dict) -> list[str]:
    # P0 passive: READ-ONLY Tenable.sc intel for one in-scope host (no scanning). The
    # Tenable.sc URL + API keys come from the environment inside the shim, never argv.
    binary = os.environ.get("VAPT_TENABLE_BIN", "vapt-tenable")
    target = _valid_host(str(args["target"]))
    return [binary, "--ip", target]


_WEB_PROBE_CLASSES_RE = re.compile(
    r"[a-z_]+(?:,[a-z_]+)*", re.ASCII,
)

# Default binary location for the shipped `vapt-web-probe` script. The broker's
# `tool_available()` check calls `shutil.which(argv[0])`, so an unqualified "vapt-web-probe"
# fails whenever `workers/bin/` isn't on PATH — which it usually isn't. Resolving to the
# absolute path on disk (co-located with the registry source) means the probe runs out of
# the box; VAPT_WEB_PROBE_BIN still overrides for operators who ship it elsewhere.
_SHIPPED_WEB_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-web-probe",
)
_SHIPPED_IDOR_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-idor-probe",
)
_SHIPPED_STORED_XSS_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-stored-xss-probe",
)
_SHIPPED_STORED_XSS_VERIFY_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-stored-xss-verify-probe",
)
_SHIPPED_CSP_CHECK_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-csp-check",
)
_SHIPPED_YAML_DESER_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-yaml-deser-probe",
)
_SHIPPED_DOM_XSS_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-dom-xss-probe",
)
_SHIPPED_RECON_FETCH_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-recon-fetch",
)
_SHIPPED_WEAK_CRED_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-weak-cred-probe",
)
_SHIPPED_XXE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-xxe-probe",
)
_SHIPPED_NOSQLI_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-nosqli-probe",
)
_SHIPPED_SESSION_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-session-probe",
)
_SHIPPED_SERVICE_AUDIT_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-service-audit",
)
_SHIPPED_STACK_FINGERPRINT_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-stack-fingerprint",
)
_SHIPPED_CSRF_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-csrf-probe",
)
_SHIPPED_PII_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-pii-probe",
)
_SHIPPED_SSJS_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-ssjs-probe",
)
_SHIPPED_AUTH_BYPASS_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-auth-bypass-probe",
)
_SHIPPED_AUTH_LIFECYCLE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-auth-lifecycle-probe",
)
_SHIPPED_WEBHOOK_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-webhook-probe",
)
_SHIPPED_API_AUDIT_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-api-audit-probe",
)
_SHIPPED_SSRF_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-ssrf-probe",
)
_SHIPPED_ACCESS_CONTROL_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-access-control-probe",
)

_SHIPPED_REST_BOLA_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-rest-bola-probe",
)

_SHIPPED_SENSITIVE_FILE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-sensitive-file-probe",
)

_SHIPPED_DEP_AUDIT_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-dep-audit-probe",
)

_SHIPPED_MASS_ASSIGN_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-mass-assign-probe",
)

_SHIPPED_BFLA_WRITE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-bfla-write-probe",
)

_SHIPPED_HEADER_AUTH_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-header-auth-probe",
)

_SHIPPED_IMPACT_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-impact-probe",
)

_SHIPPED_AUTHZ_IDOR_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-authz-idor-probe",
)

_SHIPPED_MASS_UPDATE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-mass-update-probe",
)

_SHIPPED_SQLI_EXTRACT_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-sqli-extract-probe",
)

_SHIPPED_SSTI_WIZARD_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-ssti-wizard-probe",
)

_SHIPPED_NOSQL_BODY_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-nosql-body-probe",
)

_SHIPPED_API_EXPOSURE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-api-exposure-probe",
)

_SHIPPED_JWT_FORGE_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-jwt-forge-probe",
)

_SHIPPED_AUTH_TAKEOVER_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-auth-takeover-probe",
)

_SHIPPED_URL_FETCH_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-url-fetch-probe",
)

_SHIPPED_DOMXSS_VERIFY_PROBE_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "workers", "bin", "vapt-domxss-verify-probe",
)


def _build_domxss_verify_probe(args: dict) -> list[str]:
    """Argv for the headless DOM/reflected-XSS verifier. `urls` is the discovered surface
    (the probe swaps payloads into query params and derives the SPA #/search route). Loads
    each in real headless Chrome and confirms only on actual sink execution."""
    binary = os.environ.get("VAPT_DOMXSS_VERIFY_PROBE_BIN", _SHIPPED_DOMXSS_VERIFY_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("domxss_verify_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("domxss_verify_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_url_fetch_probe(args: dict) -> list[str]:
    """Argv for the SSRF/LFI server-side URL-fetch probe. `urls` is the discovered
    surface (the probe picks URL-accepting endpoints/fields itself); optional oast_url
    enables blind-SSRF confirmation. In-scope URLs only."""
    binary = os.environ.get("VAPT_URL_FETCH_PROBE_BIN", _SHIPPED_URL_FETCH_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("url_fetch_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 120:
            break
    if not kept:
        raise ValueError("url_fetch_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    oast = str(args.get("oast_url", "")).strip()
    if oast:
        _reject_option_like(oast)
        cmd += ["--oast-url", oast]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_auth_takeover_probe(args: dict) -> list[str]:
    """Argv for the change-password-without-current account-takeover probe. `urls` is the
    discovered surface (the probe picks register/login/change-password endpoints itself and
    only touches a throwaway account it creates). In-scope URLs only."""
    binary = os.environ.get("VAPT_AUTH_TAKEOVER_PROBE_BIN", _SHIPPED_AUTH_TAKEOVER_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("auth_takeover_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 120:
            break
    if not kept:
        raise ValueError("auth_takeover_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_nosql_body_probe(args: dict) -> list[str]:
    """Argv for the NoSQL path/body operator-injection probe. `urls` is the discovered
    surface; the probe derives object-id paths and mutable-collection write endpoints
    itself. mode=read (path-only, safe) or read_write (adds body selector test)."""
    binary = os.environ.get("VAPT_NOSQL_BODY_PROBE_BIN", _SHIPPED_NOSQL_BODY_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    mode = str(args.get("mode", "read")).strip().lower()
    if mode not in ("read", "read_write"):
        raise ValueError(f"nosql_body_probe: invalid mode {mode!r}")
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("nosql_body_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 120:
            break
    if not kept:
        raise ValueError("nosql_body_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept), "--mode", mode]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_mass_assign_probe(args: dict) -> list[str]:
    """Argv for the mass-assignment / privilege-escalation probe. `urls` is the
    discovered surface; the probe keeps create/register-shaped endpoints and only
    creates throwaway accounts. In-scope URLs only."""
    binary = os.environ.get("VAPT_MASS_ASSIGN_PROBE_BIN", _SHIPPED_MASS_ASSIGN_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("mass_assign_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("mass_assign_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    login_url = str(args.get("login_url", "")).strip()
    if login_url and login_url.lower().startswith(("http://", "https://")):
        _reject_option_like(login_url)
        if urlparse(login_url).hostname == target:
            cmd += ["--login-url", login_url]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_ssti_wizard_probe(args: dict) -> list[str]:
    """Argv for the stateful multi-step SSTI extraction probe. `urls` supplies form/
    wizard endpoints (it groups them by path prefix and walks each flow). In-scope
    URLs only."""
    binary = os.environ.get("VAPT_SSTI_WIZARD_PROBE_BIN", _SHIPPED_SSTI_WIZARD_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("ssti_wizard_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("ssti_wizard_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_sqli_extract_probe(args: dict) -> list[str]:
    """Argv for the error-based SQLi data-extraction + credential-reuse probe.
    `urls` supplies param-bearing endpoints; `login_urls` optional candidates for
    credential reuse (it also derives login/admin ones from `urls`). SELECT-only
    error payloads; in-scope URLs only."""
    binary = os.environ.get("VAPT_SQLI_EXTRACT_PROBE_BIN", _SHIPPED_SQLI_EXTRACT_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("sqli_extract_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("sqli_extract_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    lu_raw = str(args.get("login_urls", "")).strip()
    if lu_raw:
        _reject_option_like(lu_raw)
        lus = [u.strip() for u in lu_raw.split(",")
               if u.strip().lower().startswith(("http://", "https://"))
               and urlparse(u.strip()).hostname == target]
        if lus:
            cmd += ["--login-urls", ",".join(lus[:8])]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_mass_update_probe(args: dict) -> list[str]:
    """Argv for the mass-assignment-on-update probe. Authenticates (self-register
    or supplied creds), then submits privileged fields to update/edit endpoints
    and confirms an escalation effect. Needs login_url; in-scope URLs only."""
    binary = os.environ.get("VAPT_MASS_UPDATE_PROBE_BIN", _SHIPPED_MASS_UPDATE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    login_url = str(args.get("login_url", "")).strip()
    if not login_url or not login_url.lower().startswith(("http://", "https://")) \
            or urlparse(login_url).hostname != target:
        raise ValueError("mass_update_probe needs an in-scope login_url")
    _reject_option_like(login_url)
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("mass_update_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("mass_update_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--login-url", login_url, "--urls", ",".join(kept)]
    reg = str(args.get("register_url", "")).strip()
    if reg and reg.lower().startswith(("http://", "https://")) and urlparse(reg).hostname == target:
        _reject_option_like(reg)
        cmd += ["--register-url", reg]
    for opt, key in (("--login-user", "login_user"), ("--login-pass", "login_pass")):
        v = str(args.get(key, "")).strip()
        if v:
            _reject_option_like(v)
            cmd += [opt, v]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_authz_idor_probe(args: dict) -> list[str]:
    """Argv for the authenticated zero-asset IDOR probe. Self-registers a fresh
    account (via register_url/login_url) and enumerates object ids on `urls`;
    optional login_user/login_pass let it use recon-detected creds when open
    registration is absent. GET-only, read-only, in-scope URLs only."""
    binary = os.environ.get("VAPT_AUTHZ_IDOR_PROBE_BIN", _SHIPPED_AUTHZ_IDOR_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("authz_idor_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("authz_idor_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    for opt, key in (("--register-url", "register_url"), ("--login-url", "login_url")):
        v = str(args.get(key, "")).strip()
        if v and v.lower().startswith(("http://", "https://")) and urlparse(v).hostname == target:
            _reject_option_like(v)
            cmd += [opt, v]
    for opt, key in (("--login-user", "login_user"), ("--login-pass", "login_pass")):
        v = str(args.get(key, "")).strip()
        if v:
            _reject_option_like(v)
            cmd += [opt, v]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_impact_probe(args: dict) -> list[str]:
    """Argv for the proof-of-impact extraction probe. `urls` is the discovered
    surface (param'd endpoints preferred). Sends exploit payloads whose success
    oracle is a secret/flag in the response. In-scope URLs only."""
    binary = os.environ.get("VAPT_IMPACT_PROBE_BIN", _SHIPPED_IMPACT_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("impact_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("impact_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_header_auth_probe(args: dict) -> list[str]:
    """Argv for the trusted identity/role header probe. `urls` is the discovered
    surface (it also adds conventional authenticated paths itself). GET-only,
    read-only, in-scope URLs only."""
    binary = os.environ.get("VAPT_HEADER_AUTH_PROBE_BIN", _SHIPPED_HEADER_AUTH_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("header_auth_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            if u not in kept:
                kept.append(u)
        if len(kept) >= 60:
            break
    if not kept:
        raise ValueError("header_auth_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_bfla_write_probe(args: dict) -> list[str]:
    """Argv for the BFLA cross-user write probe. It self-provisions two throwaway
    accounts it owns (via `register_url`), logs both in (via `login_url`) and tries
    writing one account's objects as the other. `urls` supplies templated per-user
    object paths from recon. All URLs in-scope only; needs register+login URLs."""
    binary = os.environ.get("VAPT_BFLA_WRITE_PROBE_BIN", _SHIPPED_BFLA_WRITE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    reg_url = str(args.get("register_url", "")).strip()
    login_url = str(args.get("login_url", "")).strip()
    if not reg_url or not login_url:
        raise ValueError("bfla_write_probe needs register_url and login_url")
    _reject_option_like(reg_url)
    _reject_option_like(login_url)
    # register_url may be a comma-separated candidate list; keep in-scope entries.
    reg_kept = [u.strip() for u in reg_url.split(",")
                if u.strip().lower().startswith(("http://", "https://"))
                and urlparse(u.strip()).hostname == target]
    if not reg_kept:
        raise ValueError("bfla_write_probe: no in-scope register url")
    if not login_url.lower().startswith(("http://", "https://")) or urlparse(login_url).hostname != target:
        raise ValueError("bfla_write_probe: login url out of scope")
    cmd = [binary, "--target", target, "--register-url", ",".join(reg_kept[:5]),
           "--login-url", login_url]
    urls_raw = str(args.get("urls", "")).strip()
    if urls_raw:
        _reject_option_like(urls_raw)
        kept: list[str] = []
        for u in urls_raw.split(","):
            u = u.strip()
            if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
                if u not in kept:
                    kept.append(u)
            if len(kept) >= 60:
                break
        if kept:
            cmd += ["--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_sensitive_file_probe(args: dict) -> list[str]:
    """Argv for the sensitive-file / directory-listing / null-byte-traversal probe.
    `urls` is the discovered endpoint set (the probe derives directories + files and
    tries the %2500 extension-filter bypass itself). GET-only; in-scope URLs only."""
    binary = os.environ.get("VAPT_SENSITIVE_FILE_PROBE_BIN", _SHIPPED_SENSITIVE_FILE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("sensitive_file_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 200:
            break
    if not kept:
        raise ValueError("sensitive_file_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_dep_audit_probe(args: dict) -> list[str]:
    """Argv for the dependency-audit (SCA) probe. Fetches convention manifest
    paths (package-lock.json/package.json/requirements.txt/… incl. backup +
    null-byte variants) and matches versions against OSV.dev. args: target
    (REQUIRED), base_url (optional), urls (optional discovered manifest URLs),
    insecure. GET-only; in-scope URLs only."""
    binary = os.environ.get("VAPT_DEP_AUDIT_PROBE_BIN", _SHIPPED_DEP_AUDIT_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    cmd = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url:
        _reject_option_like(base_url)
        if not base_url.lower().startswith(("http://", "https://")):
            raise ValueError(f"dep_audit_probe base_url must be http(s): {base_url!r}")
        if urlparse(base_url).hostname != target:
            raise ValueError(f"dep_audit_probe base_url off-scope: {base_url!r}")
        cmd += ["--base-url", base_url]
    urls_raw = str(args.get("urls", "")).strip()
    if urls_raw:
        _reject_option_like(urls_raw)
        kept: list[str] = []
        for u in urls_raw.split(","):
            u = u.strip()
            if not u.lower().startswith(("http://", "https://")):
                continue
            if urlparse(u).hostname != target:
                continue
            if u not in kept:
                kept.append(u)
            if len(kept) >= 50:
                break
        if kept:
            cmd += ["--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_jwt_forge_probe(args: dict) -> list[str]:
    """Argv for the JWT signature-bypass probe (alg:none forgery). Loads a valid
    bearer token from Redis and replays a forged alg:none token against protected
    endpoints from `urls`. args: target (REQUIRED), urls (comma-sep), insecure."""
    binary = os.environ.get("VAPT_JWT_FORGE_PROBE_BIN", _SHIPPED_JWT_FORGE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    cmd = [binary, "--target", target]
    urls_raw = str(args.get("urls", "")).strip()
    if urls_raw:
        _reject_option_like(urls_raw)
        kept: list[str] = []
        for u in urls_raw.split(","):
            u = u.strip()
            if not u.lower().startswith(("http://", "https://")):
                continue
            if urlparse(u).hostname != target:
                continue
            if u not in kept:
                kept.append(u)
            if len(kept) >= 60:
                break
        if kept:
            cmd += ["--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_api_exposure_probe(args: dict) -> list[str]:
    """Argv for the API-exposure probe (CORS misconfig, unauth config/version
    disclosure, CAPTCHA-answer leak). args: target (REQUIRED), base_url, urls
    (comma-sep discovered surface), insecure (bool). GET-only, read-only."""
    binary = os.environ.get("VAPT_API_EXPOSURE_PROBE_BIN", _SHIPPED_API_EXPOSURE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    cmd = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url:
        _reject_option_like(base_url)
        cmd += ["--base-url", base_url]
    urls_raw = str(args.get("urls", "")).strip()
    if urls_raw:
        _reject_option_like(urls_raw)
        kept: list[str] = []
        for u in urls_raw.split(","):
            u = u.strip()
            if not u.lower().startswith(("http://", "https://")):
                continue
            if urlparse(u).hostname != target:
                continue
            if u not in kept:
                kept.append(u)
            if len(kept) >= 120:
                break
        if kept:
            cmd += ["--urls", ",".join(kept)]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_rest_bola_probe(args: dict) -> list[str]:
    """Argv for the authenticated REST BOLA / excessive-data-exposure probe.

    Loads ONE low-privilege session from Redis (`vapt:webcookie:<run_id>:B|C|A`) and
    walks the discovered REST surface, flagging collection roots a normal user can
    read in full and objects it can read/write but does not own. `urls` is the
    discovered endpoint set (the probe derives collection/object candidates itself and
    synthesizes non-owned ids), filtered here to in-scope http(s) URLs.

    args: target (REQUIRED), urls (comma-sep, REQUIRED), mode (read|read_write),
          insecure (bool).
    """
    binary = os.environ.get("VAPT_REST_BOLA_PROBE_BIN", _SHIPPED_REST_BOLA_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    mode = str(args.get("mode", "read")).strip().lower()
    if mode not in ("read", "read_write"):
        raise ValueError(f"rest_bola_probe: invalid mode {mode!r} (expected read|read_write)")
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("rest_bola_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 150:
            break
    if not kept:
        raise ValueError("rest_bola_probe: no in-scope urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept), "--mode", mode]
    if bool(args.get("insecure")):
        cmd.append("--insecure")
    return cmd


def _build_auth_bypass_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_AUTH_BYPASS_PROBE_BIN", _SHIPPED_AUTH_BYPASS_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"auth_bypass_probe needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"auth_bypass_probe url off-scope: {url!r}")
    argv = [binary, "--target", target, "--url", url]
    uf = str(args.get("username_field", "")).strip()
    if uf:
        _reject_option_like(uf)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", uf):
            raise ValueError(f"invalid auth_bypass_probe username_field: {uf!r}")
        argv += ["--username-field", uf]
    pf = str(args.get("password_field", "")).strip()
    if pf:
        _reject_option_like(pf)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", pf):
            raise ValueError(f"invalid auth_bypass_probe password_field: {pf!r}")
        argv += ["--password-field", pf]
    extras = str(args.get("extra_fields", "")).strip()
    if extras:
        _reject_option_like(extras)
        for _pair in extras.split(","):
            _pair = _pair.strip()
            if not _pair:
                continue
            if "=" not in _pair:
                raise ValueError(f"invalid auth_bypass_probe extras: {extras!r}")
            _k, _, _v = _pair.partition("=")
            if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", _k.strip()):
                raise ValueError(f"invalid auth_bypass_probe extras key: {_k!r}")
        argv += ["--extra-fields", extras]
    authed = str(args.get("authed_endpoints", "")).strip()
    if authed:
        _reject_option_like(authed)
        for _ep in authed.split(","):
            _ep = _ep.strip()
            if _ep and not _ep.lower().startswith(("http://", "https://")):
                raise ValueError(f"auth_bypass_probe authed endpoint not http(s): {_ep!r}")
        argv += ["--authed-endpoints", authed]
    ct = str(args.get("content_type", "")).strip().lower()
    if ct == "json":
        argv += ["--content-type", "json"]
    return argv


def _build_auth_lifecycle_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_AUTH_LIFECYCLE_PROBE_BIN",
                            _SHIPPED_AUTH_LIFECYCLE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    login_url = str(args.get("login_url", "")).strip()
    if not login_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"auth_lifecycle_probe needs full http(s) login_url: {login_url!r}")
    _reject_option_like(login_url)
    if urlparse(login_url).hostname != target:
        raise ValueError(f"auth_lifecycle_probe login_url off-scope: {login_url!r}")
    argv = [binary, "--target", target, "--login-url", login_url]
    signup_url = str(args.get("signup_url", "")).strip()
    if signup_url and signup_url.lower().startswith(("http://", "https://")):
        _reject_option_like(signup_url)
        if urlparse(signup_url).hostname == target:
            argv += ["--signup-url", signup_url]
    uf = str(args.get("username_field", "email")).strip()
    _reject_option_like(uf)
    if re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", uf):
        argv += ["--username-field", uf]
    pf = str(args.get("password_field", "password")).strip()
    _reject_option_like(pf)
    if re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", pf):
        argv += ["--password-field", pf]
    extras = str(args.get("extra_fields", "")).strip()
    if extras:
        _reject_option_like(extras)
        argv += ["--extra-fields", extras]
    ct = str(args.get("content_type", "json")).strip().lower()
    if ct in ("form", "json"):
        argv += ["--content-type", ct]
    return argv


def _build_webhook_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_WEBHOOK_PROBE_BIN",
                            _SHIPPED_WEBHOOK_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url and base_url.lower().startswith(("http://", "https://")):
        _reject_option_like(base_url)
        argv += ["--base-url", base_url]
    paths = str(args.get("paths", "")).strip()
    if paths:
        _reject_option_like(paths)
        argv += ["--paths", paths]
    return argv


def _build_api_audit_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_API_AUDIT_PROBE_BIN",
                            _SHIPPED_API_AUDIT_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url and base_url.lower().startswith(("http://", "https://")):
        _reject_option_like(base_url)
        argv += ["--base-url", base_url]
    login_url = str(args.get("login_url", "")).strip()
    if login_url and login_url.lower().startswith(("http://", "https://")):
        _reject_option_like(login_url)
        argv += ["--login-url", login_url]
    paths = str(args.get("paths", "")).strip()
    if paths:
        _reject_option_like(paths)
        argv += ["--paths", paths]
    return argv


def _build_stack_fingerprint(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_STACK_FINGERPRINT_BIN", _SHIPPED_STACK_FINGERPRINT_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url and base_url.lower().startswith(("http://", "https://")):
        _reject_option_like(base_url)
        argv += ["--base-url", base_url]
    host_header = str(args.get("host_header", "") or args.get("domain", "")).strip()
    if host_header:
        _reject_option_like(host_header)
        argv += ["--host-header", _valid_host(host_header)]
    return argv


def _build_service_audit(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_SERVICE_AUDIT_BIN", _SHIPPED_SERVICE_AUDIT_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    ports = str(args.get("ports", "")).strip()
    if ports:
        _reject_option_like(ports)
        if not all(p.strip().isdigit() for p in ports.split(",") if p.strip()):
            raise ValueError(f"service_audit ports must be a comma-separated port list: {ports!r}")
        argv += ["--ports", ports]
    domain = str(args.get("domain", "") or args.get("host_header", "")).strip()
    if domain:
        _reject_option_like(domain)
        argv += ["--domain", _valid_host(domain)]
    return argv


def _build_ssrf_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_SSRF_PROBE_BIN", _SHIPPED_SSRF_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url and base_url.lower().startswith(("http://", "https://")):
        _reject_option_like(base_url)
        argv += ["--base-url", base_url]
    cookie = str(args.get("cookie", "")).strip()
    if cookie:
        _reject_option_like(cookie)
        argv += ["--cookie", cookie]
    token = str(args.get("token", "")).strip()
    if token:
        _reject_option_like(token)
        argv += ["--token", token]
    paths = str(args.get("paths", "")).strip()
    if paths:
        _reject_option_like(paths)
        argv += ["--paths", paths]
    return argv


def _build_access_control_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_ACCESS_CONTROL_PROBE_BIN",
                            _SHIPPED_ACCESS_CONTROL_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    argv = [binary, "--target", target]
    base_url = str(args.get("base_url", "")).strip()
    if base_url and base_url.lower().startswith(("http://", "https://")):
        _reject_option_like(base_url)
        argv += ["--base-url", base_url]
    cookie = str(args.get("cookie", "")).strip()
    if cookie:
        _reject_option_like(cookie)
        argv += ["--cookie", cookie]
    token = str(args.get("token", "")).strip()
    if token:
        _reject_option_like(token)
        argv += ["--token", token]
    login_url = str(args.get("login_url", "")).strip()
    if login_url and login_url.lower().startswith(("http://", "https://")):
        _reject_option_like(login_url)
        argv += ["--login-url", login_url]
    signup_url = str(args.get("signup_url", "")).strip()
    if signup_url and signup_url.lower().startswith(("http://", "https://")):
        _reject_option_like(signup_url)
        argv += ["--signup-url", signup_url]
    return argv


def _build_nosqli_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_NOSQLI_PROBE_BIN", _SHIPPED_NOSQLI_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    cmd = [binary, "--target", target]
    login_url = str(args.get("login_url", "")).strip()
    if login_url:
        if not login_url.lower().startswith(("http://", "https://")):
            raise ValueError(f"nosqli_probe needs full http(s) login_url: {login_url!r}")
        if urlparse(login_url).hostname != target:
            raise ValueError(f"nosqli_probe login_url off-scope: {login_url!r}")
        cmd += ["--login-url", login_url]
    user_field = str(args.get("user_field", "")).strip()
    if user_field and re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,60}", user_field):
        cmd += ["--user-field", user_field]
    pass_field = str(args.get("pass_field", "")).strip()
    if pass_field and re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,60}", pass_field):
        cmd += ["--pass-field", pass_field]
    urls = str(args.get("urls", "")).strip()
    if urls:
        _reject_option_like(urls)
        kept = []
        for u in urls.split(","):
            u = u.strip()
            if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
                kept.append(u)
        if kept:
            cmd += ["--urls", ",".join(kept[:10])]
    params = str(args.get("params", "")).strip()
    if params and re.fullmatch(r"[A-Za-z0-9_,.\-]{1,200}", params):
        cmd += ["--params", params]
    return cmd


def _build_session_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_SESSION_PROBE_BIN", _SHIPPED_SESSION_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    login_url = str(args.get("login_url", "")).strip()
    if not login_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"session_probe needs full http(s) login_url: {login_url!r}")
    if urlparse(login_url).hostname != target:
        raise ValueError(f"session_probe login_url off-scope: {login_url!r}")
    cmd = [binary, "--target", target, "--login-url", login_url]
    username = str(args.get("username", "")).strip()
    password = str(args.get("password", "")).strip()
    if username:
        cmd += ["--username", username]
    if password:
        cmd += ["--password", password]
    return cmd


def _build_csrf_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_CSRF_PROBE_BIN", _SHIPPED_CSRF_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("csrf_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            kept.append(u)
        if len(kept) >= 10:
            break
    if not kept:
        raise ValueError("csrf_probe: no in-scope urls to test")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    ct = str(args.get("content_type", "")).strip().lower()
    if ct == "json":
        cmd += ["--content-type", "json"]
    return cmd


def _build_pii_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_PII_PROBE_BIN", _SHIPPED_PII_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("pii_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept = []
    for u in urls_raw.split(","):
        u = u.strip()
        if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
            kept.append(u)
        if len(kept) >= 20:
            break
    if not kept:
        raise ValueError("pii_probe: no in-scope urls to scan")
    return [binary, "--target", target, "--urls", ",".join(kept)]


def _build_ssjs_probe(args: dict) -> list[str]:
    binary = os.environ.get("VAPT_SSJS_PROBE_BIN", _SHIPPED_SSJS_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"ssjs_probe needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"ssjs_probe url off-scope: {url!r}")
    cmd = [binary, "--target", target, "--url", url]
    method = str(args.get("method", "post")).strip().lower()
    if method in ("get", "post"):
        cmd += ["--method", method]
    fields = str(args.get("fields", "")).strip()
    if not fields:
        raise ValueError("ssjs_probe needs --fields (e.g. 'preTax:100,roth:100')")
    _reject_option_like(fields)
    if not re.fullmatch(r"[A-Za-z0-9_:.,\-]{1,500}", fields):
        raise ValueError(f"ssjs_probe: invalid fields spec: {fields!r}")
    cmd += ["--fields", fields]
    return cmd


def _build_csp_check(args: dict) -> list[str]:
    """Argv for the CSP posture evaluator. GET one in-scope URL, parse the
    Content-Security-Policy + Report-Only headers, apply weakness rules
    (unsafe-inline, unsafe-eval, wildcards, missing strict-dynamic / Trusted
    Types / frame-ancestors / object-src 'none'). argv-only.

    args:
      target — in-scope host (REQUIRED, scope-checked).
      url    — full http(s) URL to fetch (REQUIRED, must match target host).
    """
    binary = os.environ.get("VAPT_CSP_CHECK_BIN", _SHIPPED_CSP_CHECK_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    # When the caller supplied only `target` (e.g. the top-level planner picked this
    # tool from the SCAN catalog but didn't know which URL to probe), fall back to
    # the base URL on port 80 — same convention `nuclei_safe` and `wafw00f` use.
    # The webvuln dispatcher overrides this with the specific port/scheme URL for
    # each discovered web base, so the full /per-base/ pass still happens later.
    if not url:
        scheme = "http" if str(args.get("scheme", "")).lower() != "https" else "https"
        port = str(args.get("port", "")).strip()
        if port and not re.fullmatch(r"\d{1,5}", port):
            raise ValueError(f"invalid port: {port!r}")
        url = f"{scheme}://{target}" + (f":{port}" if port else "") + "/"
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"csp_check needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"csp_check url off-scope: {url!r}")
    return [binary, "--target", target, "--url", url]


def _build_stored_xss_probe(args: dict) -> list[str]:
    """Argv for the deterministic stored-XSS probe. POSTs a unique canary payload
    to the submit endpoint, GETs the view URL, confirms persistence by matching
    the canary in the view body. Dalfox's blind spot (POST-only inspection) is
    exactly this flow — stored XSS lives on review/comment/profile endpoints that
    render the stored content on a DIFFERENT page.

    args:
      target    — in-scope host (REQUIRED, scope-checked).
      post_url  — full http(s) URL that stores the content (REQUIRED).
      view_url  — full http(s) URL that renders stored content (REQUIRED).
      param     — form parameter name that carries user text (REQUIRED).
      data      — optional extra k=v[&k=v] body fields (CSRF tokens, hidden ids).

    Session cookie is injected via the subprocess env (`VAPT_WEB_LOGIN_COOKIE`),
    same as every other authenticated-web tool; the shim reads it from env +
    Redis per the standard pattern. argv is argv-only, shell=False.
    """
    binary = os.environ.get("VAPT_STORED_XSS_PROBE_BIN", _SHIPPED_STORED_XSS_PROBE_BIN)
    target = _valid_host(str(args["target"]))

    post_url = str(args.get("post_url", "")).strip()
    if not post_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"stored_xss_probe needs full http(s) post_url: {post_url!r}")
    _reject_option_like(post_url)
    if urlparse(post_url).hostname != target:
        raise ValueError(f"stored_xss_probe post_url off-scope: {post_url!r}")

    view_url = str(args.get("view_url", "")).strip()
    if not view_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"stored_xss_probe needs full http(s) view_url: {view_url!r}")
    _reject_option_like(view_url)
    if urlparse(view_url).hostname != target:
        raise ValueError(f"stored_xss_probe view_url off-scope: {view_url!r}")

    param = str(args.get("param", "")).strip()
    if not param:
        raise ValueError("stored_xss_probe needs `param` (the form field name)")
    _reject_option_like(param)
    if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", param):
        raise ValueError(f"invalid stored_xss_probe param: {param!r}")

    argv = [binary, "--target", target,
            "--post-url", post_url, "--view-url", view_url,
            "--param", param]

    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*", data
        ):
            raise ValueError(f"invalid stored_xss_probe data: {data!r}")
        argv += ["--data", data]
    ct = str(args.get("content_type", "")).strip().lower()
    if ct == "json":
        argv += ["--content-type", "json"]
    return argv


def _build_stored_xss_verify_probe(args: dict) -> list[str]:
    """Argv for the HEADLESS stored-XSS verifier. Same (post_url, view_url, param) shape as
    stored_xss_probe, but it renders the view in real headless Chrome with the authenticated
    session injected and confirms ONLY on actual sink execution — the SPA client-render case
    the server-reflection probe cannot see. argv-only, shell=False, scope-checked."""
    binary = os.environ.get("VAPT_STORED_XSS_VERIFY_PROBE_BIN",
                            _SHIPPED_STORED_XSS_VERIFY_PROBE_BIN)
    target = _valid_host(str(args["target"]))

    post_url = str(args.get("post_url", "")).strip()
    if not post_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"stored_xss_verify_probe needs full http(s) post_url: {post_url!r}")
    _reject_option_like(post_url)
    if urlparse(post_url).hostname != target:
        raise ValueError(f"stored_xss_verify_probe post_url off-scope: {post_url!r}")

    view_url = str(args.get("view_url", "")).strip()
    if not view_url.lower().startswith(("http://", "https://")):
        raise ValueError(f"stored_xss_verify_probe needs full http(s) view_url: {view_url!r}")
    _reject_option_like(view_url)
    if urlparse(view_url).hostname != target:
        raise ValueError(f"stored_xss_verify_probe view_url off-scope: {view_url!r}")

    param = str(args.get("param", "")).strip()
    if not param or not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", param):
        raise ValueError(f"invalid stored_xss_verify_probe param: {param!r}")

    argv = [binary, "--target", target, "--post-url", post_url,
            "--view-url", view_url, "--param", param]
    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*", data
        ):
            raise ValueError(f"invalid stored_xss_verify_probe data: {data!r}")
        argv += ["--data", data]
    ct = str(args.get("content_type", "")).strip().lower()
    if ct == "json":
        argv += ["--content-type", "json"]
    if bool(args.get("insecure")):
        argv.append("--insecure")
    return argv


def _build_weak_cred_probe(args: dict) -> list[str]:
    """Argv for the weak-credential probe.

    POSTs a bounded set (≤16) of common default credential pairs against
    a login form and classifies success by response-diff signals (status
    redirect, session cookie emission, body-size shift, absence of a
    failure marker). Catches the classic default-cred bug on apps that
    ship with a web DB manager (phpLiteAdmin, Tomcat, Jenkins).

    args:
      target          — in-scope host (REQUIRED, scope-checked).
      url             — full http(s) POST URL of the login form (REQUIRED).
      username_field  — form field name for the username (default: "username").
                        Pass empty string / "__PASSWORD_ONLY__" sentinel for
                        password-only forms (phpLiteAdmin shape).
      password_field  — form field name for the password (default: "password").
      extra_fields    — "k=v,k2=v2" string of hidden/required extras the
                        form expects on every submit (CSRF tokens, submit
                        button name=value, etc.). Pass "" / "__NONE__" if
                        none; the probe tolerates missing --extra-fields.

    Bounded: 16 pairs max, one request each, 150s wall-clock budget. No
    shell, no eval, no cred-stuffing sweep. Argv-only.
    """
    binary = os.environ.get("VAPT_WEAK_CRED_PROBE_BIN", _SHIPPED_WEAK_CRED_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"weak_cred_probe needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"weak_cred_probe url off-scope: {url!r}")
    argv = [binary, "--target", target, "--url", url]
    # Username field — accept the sentinel for password-only mode.
    uf = str(args.get("username_field", "username")).strip()
    if uf == "":
        uf = "__PASSWORD_ONLY__"
    _reject_option_like(uf)
    if uf != "__PASSWORD_ONLY__" and not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]{1,64}", uf):
        raise ValueError(f"invalid weak_cred_probe username_field: {uf!r}")
    argv += ["--username-field", uf]
    pf = str(args.get("password_field", "password")).strip() or "password"
    _reject_option_like(pf)
    if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", pf):
        raise ValueError(f"invalid weak_cred_probe password_field: {pf!r}")
    argv += ["--password-field", pf]
    extras = str(args.get("extra_fields", "")).strip() or "__NONE__"
    _reject_option_like(extras)
    # Validate the k=v,k=v shape (OR the sentinel). Keep forgiving: empty
    # values are fine (common for checkbox pre-fill), but keys must be
    # simple identifiers so a malformed field can't inject argv.
    if extras != "__NONE__":
        for _pair in extras.split(","):
            _pair = _pair.strip()
            if not _pair:
                continue
            if "=" not in _pair:
                raise ValueError(f"invalid weak_cred_probe extras shape: {extras!r}")
            _k, _, _v = _pair.partition("=")
            if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", _k.strip()):
                raise ValueError(f"invalid weak_cred_probe extras key: {_k!r}")
            if any(ch in _v for ch in ("\r", "\n", "\x00", "&", ",")):
                raise ValueError(f"invalid weak_cred_probe extras value: {_v!r}")
    argv += ["--extra-fields", extras]
    ct = str(args.get("content_type", "")).strip().lower()
    if ct == "json":
        argv += ["--content-type", "json"]
    # Optional discovered collection URLs to harvest real user emails from (authed) for
    # targeted weak-password attempts. Scope-checked; only in-scope http(s) URLs pass.
    hv = str(args.get("harvest_urls", "")).strip()
    if hv:
        clean = []
        for u in hv.split(","):
            u = u.strip()
            if u.lower().startswith(("http://", "https://")) and urlparse(u).hostname == target:
                _reject_option_like(u)
                clean.append(u)
        if clean:
            argv += ["--harvest-urls", ",".join(clean[:12])]
    return argv


def _build_xxe_probe(args: dict) -> list[str]:
    """Argv for the deterministic XXE probe.

    Sends up to 6 XML External Entity payload shapes to a POST (or GET)
    endpoint and classifies response-body file-leaks as confirmed XXE.
    Payloads target /etc/passwd, /etc/hostname, Windows win.ini, and
    PHP's base64 stream filter. ONE request per payload; stops on first
    confirmed hit.

    args:
      target        — in-scope host (REQUIRED, scope-checked).
      url           — full http(s) URL that accepts XML (REQUIRED).
      method        — "post" (default) or "get".
      param         — form-field / query-string name to carry the XML
                      (default: raw body on POST, "xml" on GET).
      extra_fields  — optional k=v[,k=v,...] CSRF tokens / hidden ids.

    All payloads are read-only file-disclosure shapes — never emits
    system() / exec() tags, never attempts OOB callbacks to attacker
    hosts, never writes files. argv-only, shell=False.
    """
    binary = os.environ.get("VAPT_XXE_PROBE_BIN", _SHIPPED_XXE_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"xxe_probe needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"xxe_probe url off-scope: {url!r}")
    method = str(args.get("method", "post")).strip().lower()
    if method not in ("get", "post"):
        raise ValueError(f"xxe_probe method must be get|post: {method!r}")
    param = str(args.get("param", "")).strip()
    if param and not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", param):
        raise ValueError(f"invalid xxe_probe param: {param!r}")
    extras = str(args.get("extra_fields", "")).strip()
    if extras:
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]*(?:,[A-Za-z0-9_.\-\[\]]+=[^&\s]*)*",
                extras):
            raise ValueError(f"invalid xxe_probe extras shape: {extras!r}")
    argv = [binary, "--target", target, "--url", url, "--method", method]
    if param:
        argv += ["--param", param]
    if extras:
        argv += ["--extra-fields", extras]
    return argv


def _build_yaml_deser_probe(args: dict) -> list[str]:
    """Argv for the deterministic YAML-deserialization probe.

    POSTs a yaml.load-targeted payload (``!!python/object/apply:time.sleep [5]``)
    to an endpoint that accepts YAML. If the response delays by ~5s TWICE,
    the loader deserialized the tag — confirmed unsafe yaml.load usage, which
    is a textbook RCE primitive on PyYAML-backed apps.

    args:
      target — in-scope host (REQUIRED, scope-checked).
      url    — full http(s) URL that accepts YAML (REQUIRED).
      field  — optional form-field name (default: "yaml") for form-encoded
               submissions; ignored when the server accepts raw YAML body.

    Payload uses time.sleep + os.getcwd ONLY (read-only, side-effect-free).
    NEVER emits os.system, subprocess.*, file-write tags, or shell meta —
    the probe is bounded to confirming deserialization, never exploitation.
    """
    binary = os.environ.get("VAPT_YAML_DESER_PROBE_BIN", _SHIPPED_YAML_DESER_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"yaml_deser_probe needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"yaml_deser_probe url off-scope: {url!r}")
    argv = [binary, "--target", target, "--url", url]
    field = str(args.get("field", "")).strip()
    if field:
        _reject_option_like(field)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", field):
            raise ValueError(f"invalid yaml_deser_probe field: {field!r}")
        argv += ["--field", field]
    return argv


def _build_recon_fetch(args: dict) -> list[str]:
    """Authenticated recon fetch — a single LLM-callable primitive for the Stage-3
    recon loop. GET or POST one in-scope URL with the admin session cookie, return
    structured JSON (status, content_type, allow, body(8KB), parsed forms, hrefs).
    Lets the LLM explore the authenticated surface the way an operator would —
    pull a page, read the form fields, decide the next probe — without parsing
    HTML itself.

    args:
      target  — in-scope host (REQUIRED, scope-checked).
      url     — full http(s) URL on the target (REQUIRED).
      method  — "get" (default) or "post".
      data    — optional POST body ("k=v[&k=v...]") — same validator as http_fetch.

    Argv-only, shell=False. Session cookie injected automatically via env
    (VAPT_WEB_LOGIN_COOKIE) or the per-run Redis slot.
    """
    binary = os.environ.get("VAPT_RECON_FETCH_BIN", _SHIPPED_RECON_FETCH_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"vapt-recon-fetch needs full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"vapt-recon-fetch url off-scope: {url!r}")
    method = str(args.get("method", "get")).strip().lower()
    if method not in ("get", "post"):
        raise ValueError(f"invalid recon-fetch method: {method!r}")
    argv = [binary, "--target", target, "--url", url, "--method", method]
    data = str(args.get("data", "")).strip()
    if data:
        _reject_option_like(data)
        if not re.fullmatch(
            r"[A-Za-z0-9_.\-\[\]]+=[^&\s]+(?:&[A-Za-z0-9_.\-\[\]]+=[^&\s]+)*",
            data,
        ):
            raise ValueError(f"invalid recon-fetch data: {data!r}")
        argv += ["--data", data]
    return argv


def _build_dom_xss_probe(args: dict) -> list[str]:
    """Argv for the deterministic DOM-XSS probe (static JS taint analysis).

    Detects DOM-based XSS where a client-controlled source (location.hash/search,
    document.URL/referrer/cookie, window.name, …) flows into a dangerous sink
    (innerHTML, document.write, eval, …) in page JavaScript. Catches fragment
    (`#…`) sinks that NEVER reach the server and that dalfox's param-mining
    misses. Read-only: fetches pages + same-origin scripts, never sends payloads.

    args:
      target — in-scope host (REQUIRED, scope-checked).
      urls   — comma-separated in-scope page URLs to analyse (REQUIRED).
    """
    binary = os.environ.get("VAPT_DOM_XSS_PROBE_BIN", _SHIPPED_DOM_XSS_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("dom_xss_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if urlparse(u).hostname != target:
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 30:
            break
    if not kept:
        raise ValueError("dom_xss_probe: no in-scope urls to analyse")
    return [binary, "--target", target, "--urls", ",".join(kept)]


def _build_idor_probe(args: dict) -> list[str]:
    """Argv for the deterministic IDOR (Insecure Direct Object Reference) probe.

    Needs TWO authenticated sessions (operator supplies two credential sets at run
    creation on an auto-approve run). The probe loads both cookies from Redis under
    `vapt:webcookie:<run_id>:A` and `:B`, requests each discovered URL as both users,
    and flags cross-tenant access (user B accessing user A's `/order/42`).

    args:
      target — in-scope host (REQUIRED).
      urls   — comma-separated list of in-scope http(s) URLs with numeric IDs (REQUIRED).
      mode   — "read" (default, GET-based view IDOR) or "delete" (POST/DELETE
               destructive IDOR on /order/delete, /order/cancel, etc.).

    The probe's internal filter keeps only URLs matching `/\\d{1,10}` AND the target host;
    off-scope / non-ID URLs are discarded, so an over-eager caller can't DoS the target.
    """
    binary = os.environ.get("VAPT_IDOR_PROBE_BIN", _SHIPPED_IDOR_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    mode = str(args.get("mode", "read")).strip().lower()
    if mode not in ("read", "delete"):
        raise ValueError(f"idor_probe: invalid mode {mode!r} (expected read|delete)")
    urls_raw = str(args.get("urls", "")).strip()
    if not urls_raw:
        raise ValueError("idor_probe needs comma-separated urls")
    _reject_option_like(urls_raw)
    # The v3 probe accepts THREE kinds of in-scope URL and does its own filtering:
    #   - object URLs with an id/token (numeric /order/42, hex /order?id=<32hex>, uuid)
    #   - listing pages (/orders, /account, /invoices …) it harvests for ownership
    #   - numeric URLs for the enumeration fallback
    # Token = long hex (>=16) OR uuid OR 1-10 digits. We keep a validation gate so
    # a bad LLM proposal can't feed arbitrary off-pattern URLs, but it is broad.
    # Dynamic: any /<word>/<token> or ?<param_id>=<token> is accepted. No hardcoded nouns.
    _tok = (r"(?:[0-9a-f]{16,}"
            r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            r"|\d{1,10})")
    _obj_re = re.compile(
        r"/[a-zA-Z][a-zA-Z0-9_-]{1,30}"
        r"(?:/track)?/" + _tok + r"(?:[/?]|$)"
        r"|[?&](?:[a-zA-Z_]*(?:_id|Id|ID)|id|oid|uid|pid|ref|num|token|uuid|guid)="
        + _tok + r"(?:&|$)"
        r"|/\d{1,10}(?:/|\?|$)",
        re.IGNORECASE,
    )
    _listing_re = re.compile(
        r"/[a-zA-Z][a-zA-Z0-9_-]{1,30}/?$",
        re.IGNORECASE,
    )
    # A "listing" endpoint worth IDOR-probing is a collection you can enumerate —
    # typically a PLURAL noun (/users, /orders). Auth/action endpoints (/register,
    # /login) and non-collection single words (/no-id) are NOT IDOR targets; the old
    # /<word>$ match treated them as listings and produced noise.
    _non_listing = {
        "register", "signup", "signin", "login", "logout", "auth", "oauth",
        "reset", "forgot", "verify", "confirm", "password", "token", "callback",
        "subscribe", "unsubscribe", "search", "health", "status", "ping", "me",
    }

    def _is_listing(path: str) -> bool:
        if not _listing_re.search(path or ""):
            return False
        word = (path or "").rstrip("/").rsplit("/", 1)[-1].lower()
        return word not in _non_listing and word.endswith("s") and len(word) >= 3

    kept: list[str] = []
    for u in urls_raw.split(","):
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        p = urlparse(u)
        if p.hostname != target:
            continue
        if not (_obj_re.search(u) or _is_listing(p.path or "")):
            continue
        if u not in kept:
            kept.append(u)
        if len(kept) >= 100:  # per-invocation cap
            break
    if not kept:
        raise ValueError("idor_probe: no in-scope object/listing urls to probe")
    cmd = [binary, "--target", target, "--urls", ",".join(kept)]
    if mode == "delete":
        cmd += ["--mode", "delete"]
    return cmd


def _build_web_param_probe(args: dict) -> list[str]:
    """Argv for the deterministic web probe. The script is shipped at `workers/bin/
    vapt-web-probe` and the binary is env-overridable like every other tool.

    args:
      target  — in-scope host (scope check); REQUIRED.
      url     — full http(s) URL on the target (REQUIRED).
      param   — optional pinned param name (A-Za-z0-9 _.-[]), for a signal from arjun/wapiti.
      classes — optional comma-separated subset (default = all).
    """
    binary = os.environ.get("VAPT_WEB_PROBE_BIN", _SHIPPED_WEB_PROBE_BIN)
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"web_param_probe needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"web_param_probe url off-scope: {url!r}")
    argv = [binary, "--target", target, "--url", url]
    param = str(args.get("param", "")).strip()
    if param:
        _reject_option_like(param)
        if not re.fullmatch(r"[A-Za-z0-9_.\-\[\]]{1,64}", param):
            raise ValueError(f"invalid param name: {param!r}")
        argv += ["--param", param]
    classes = str(args.get("classes", "")).strip()
    if classes:
        _reject_option_like(classes)
        if not _WEB_PROBE_CLASSES_RE.fullmatch(classes):
            raise ValueError(f"invalid classes list: {classes!r}")
        argv += ["--classes", classes]
    # HTTP method for parameterised probes (ssti, sqli, xss). POST sends params in the
    # body (urlencoded by default; application/json when `content_type` is set) so
    # register/feedback/comment-style sinks that only accept POST get real coverage.
    method = str(args.get("method", "")).strip().lower()
    if method:
        if method not in ("get", "post"):
            raise ValueError(f"invalid method: {method!r}")
        argv += ["--method", method]
    content_type = str(args.get("content_type", "")).strip().lower()
    if content_type:
        if content_type not in ("application/x-www-form-urlencoded", "application/json"):
            raise ValueError(f"invalid content_type: {content_type!r}")
        argv += ["--data-content-type", content_type]
    if args.get("insecure"):
        argv.append("--insecure")
    return argv


def _build_dalfox(args: dict) -> list[str]:
    """dalfox XSS fuzzer against a specific in-scope URL. Detects reflected XSS with filter
    bypasses that wapiti misses AND DOM XSS via a headless browser (dalfox launches Chrome
    for DOM analysis — this is the gap we have today, as our other tools only see the
    server-rendered response). P2 intrusive → human-gated at execution.

    args:
      target  — in-scope host (scope check).
      url     — full http(s) URL for the endpoint to fuzz. Query params/body sinks are
                tested; GET only here (POST would need body data we don't carry forward).
      param   — optional pinned parameter name (uses dalfox `-p`) when the planner has one
                from arjun/wapiti.

    Dalfox output is parsed by _dalfox in normalize.py from its `--format json` emission.
    Scope: argv-only (shell=False), url validated for in-host match, no option-like tokens.
    """
    binary = os.environ.get("VAPT_DALFOX_BIN",
                            os.path.expanduser("~/go/bin/dalfox"))
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"dalfox needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    if urlparse(url).hostname != target:
        raise ValueError(f"dalfox url off-scope: {url!r}")
    _payload_file = os.path.join(os.path.dirname(__file__), "data", "xss_bypass.txt")
    argv = [binary, "url", url, "--format", "json", "--no-color",
            # NOTE: `--silence` was removed in v1.1 — in dalfox 2.13.0 it suppresses the
            # per-request progress AND can suppress JSON output on fast exits (verified
            # against the 0.5s unexplained exits observed on DineHub). The banner lines
            # dalfox prints with silence off are tolerable noise; `_first_json` tolerates
            # surrounding text.
            # Keep output focused: PoCs for verified + reflected hits only. Dalfox's "grep"
            # tier is lower-signal noise (regex matches in response bodies) and would
            # overload the normalizer with ambiguous observations.
            "--only-poc", "r,v",]
    if os.path.isfile(_payload_file):
        argv += ["--custom-payload", _payload_file]
    argv += [
            # Follow redirects — DineHub routes return 302 to /auth/login on a logged-out
            # session; the login-cookie path below makes it unnecessary, but following them
            # also catches reflected sinks in the redirect target.
            "--follow-redirects",
            # Cap request worker count so dalfox can't swamp the throttle-managed target.
            "--worker", "8",
            "--timeout", "15"]
    # Optional pinned param from upstream (arjun/wapiti) — dalfox's `-p` restricts scanning
    # to that parameter, finishing much faster when we already know where to look.
    param = str(args.get("param", "")).strip()
    if param:
        _reject_option_like(param)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-\[\]]{0,63}", param):
            raise ValueError(f"dalfox param must be an identifier: {param!r}")
        argv += ["-p", param]
    # POST body support for stored-XSS sinks (/feedback, /review, /auth/register,
    # /admin/announcement etc.). Without -X POST + -d <body>, dalfox always GETs the
    # URL and misses stored XSS entirely — the planner now emits a POST variant for
    # discovered form endpoints and this builder has to carry it through.
    method = str(args.get("method") or "").strip().lower()
    if method:
        if method not in ("get", "post"):
            raise ValueError(f"invalid dalfox method: {method!r}")
        if method == "post":
            argv += ["-X", "POST"]
    data = str(args.get("data") or "").strip()
    if data:
        if any(ch in data for ch in ("\r", "\n", "\x00")):
            raise ValueError("dalfox data contains control characters")
        _reject_option_like(data)
        if len(data) > 4096:
            raise ValueError("dalfox data too long")
        argv += ["-d", data]
    _c = _web_login_cookie()
    if _c:
        # Dual-track the cookie:
        #   1. -C puts it on the raw HTTP requests dalfox makes directly
        #   2. --cookie-from-raw loads it into the HEADLESS CHROME cookie jar so the
        #      DOM-mining / verified-XSS passes carry the authenticated session too.
        # Without (2), dalfox's Chrome pass on an auth-only route (DineHub admin) hits a
        # 302 → login and finishes in ~2s with "no XSS" — the symptom we saw on prior runs.
        argv += ["-C", _c]
        # Build a minimal raw HTTP request file that dalfox parses to extract cookies.
        # Lives in /tmp with 0600 perms; dalfox reads it synchronously then subprocess
        # exits, so we clean it up after exec in the broker (see _cleanup_dalfox_tempfile).
        import tempfile as _tempfile
        host = urlparse(url).hostname or target
        raw_req = (
            f"GET {urlparse(url).path or '/'} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Cookie: {_c}\r\n"
            f"User-Agent: vapt-dalfox/1.0\r\n\r\n"
        )
        fd, tmp_path = _tempfile.mkstemp(prefix="vapt-dalfox-", suffix=".req")
        try:
            os.write(fd, raw_req.encode())
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o600)
        argv += ["--cookie-from-raw", tmp_path]
    return argv


def _build_burp_request(args: dict) -> list[str]:
    # P1: issue a single approved request through the Burp proxy (read/request only).
    # Binary overridable so the worker can point at the repo's shim (workers/bin/vapt-burp)
    # or an installed copy.
    binary = os.environ.get("VAPT_BURP_BIN", "vapt-burp")
    target = _valid_host(str(args["target"]))
    scheme = "http" if str(args.get("scheme", "")).lower() == "http" else "https"
    argv = [binary, "request", "--url", f"{scheme}://{target}"]
    port = args.get("port")
    if port is not None and str(port) != "":
        p = str(port)
        if not re.fullmatch(r"\d{1,5}", p) or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port: {port!r}")
        argv = [binary, "request", "--url", f"{scheme}://{target}:{p}"]
    return argv


def _build_poc_screenshot(args: dict) -> list[str]:
    # P2: capture a single screenshot as PoC evidence via a platform shim (BAR-30).
    target = _valid_host(str(args["target"]))
    return ["vapt-poc-screenshot", "--url", f"https://{target}"]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.id] = spec

    def get(self, tool_id: str) -> ToolSpec:
        if tool_id not in self._tools:
            raise KeyError(f"unknown tool: {tool_id}")
        return self._tools[tool_id]

    def all(self) -> list[ToolSpec]:
        return list(self._tools.values())


REGISTRY = ToolRegistry()

# First safe adapter (Week 1 exit gate needs exactly one safe tool).
REGISTRY.register(
    ToolSpec(
        id="dns_resolve",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.RECON],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_dns,
        timeout_s=30,
        description="Passive DNS resolution of an approved domain.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="http_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_httpx,
        timeout_s=60,
        description="Bounded HTTP probe: status code + title for an approved URL.",
    )
)

# --------------------------------------------------------------------------- #
# Week 3: web & network adapter families. Each maps a profile to a policy class;
# the harness + policy engine gate them. Binaries are invoked argv-only, never a shell.
# --------------------------------------------------------------------------- #
REGISTRY.register(
    ToolSpec(
        id="nmap_service_scan",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nmap,
        timeout_s=600,
        description="Bounded TCP connect service discovery (fixed timing, approved ports).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="searchsploit",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_searchsploit,
        timeout_s=60,
        target_kind="local",
        description="Offline Exploit-DB (searchsploit) lookup for a CVE / keyword — "
                    "public-exploit availability, no host contact.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nuclei_cve",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nuclei_cve,
        timeout_s=180,
        description="Run the nuclei template for one specific CVE against the host to "
                    "confirm the version-matched CVE actually fires.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nmap_vuln",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nmap_vuln,
        timeout_s=900,
        description="Service→CVE matching: nmap -sV + vulners maps detected service "
                    "versions to known CVEs with CVSS scores.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="win_vuln_scan",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_win_vuln,
        timeout_s=300,
        description="Safe Windows vulnerability DETECTION (nmap smb-vuln-ms17-010 / "
                    "EternalBlue) — checks, never exploits or crashes.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="win_vuln_aggressive",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_win_vuln_aggressive,
        timeout_s=300,
        description="Aggressive Windows vuln checks that CAN crash the host "
                    "(smb-vuln-ms08-067, rdp-vuln-ms12-020) — intrusive, always human-gated.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="host_scripts",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_host_scripts,
        timeout_s=300,
        description="Bounded nmap NSE discovery scripts on Windows service ports "
                    "(SMB signing, SMB OS, RDP info, NetBIOS) — safe category only.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nuclei_safe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nuclei,
        timeout_s=600,
        description="Reviewed non-intrusive Nuclei templates (info/low/medium).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nuclei_intrusive",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nuclei,
        timeout_s=600,
        description="Intrusive Nuclei templates (high/critical) — requires approval.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nuclei_dast",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nuclei_dast,
        timeout_s=900,
        description="Nuclei DAST fuzzing of discovered parameters (XSS/LFI/SSRF/redirect/"
                    "SSTI/XXE on query params) — sends payloads, requires approval.",
    )
)
# arjun is also in the catalog, but the catalog template can only ever hit the site ROOT
# (scheme://host[:port], no path) — where there are no parameters to find. We register a
# built-in that accepts an explicit in-scope endpoint `url`, so param discovery can be pointed
# at each DISCOVERED route (/search, /order, …) where the real parameters live.
REGISTRY.register(
    ToolSpec(
        id="arjun",
        version="1.1",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_arjun,
        timeout_s=90,  # 90s is 6x the manual-run time; a hang past that = wedged target
        description="HTTP hidden-parameter discovery for a specific endpoint URL.",
    )
)
# NOTE: the catalog `sstimap` stays ATTACK-agent-only (that invariant is tested). This
# `ssti_detect` is a SEPARATE, non-destructive DETECTION variant the governed web phase may
# use: it takes an explicit URL + optional POST data and ONLY detects SSTI (no --os-cmd,
# no --os-shell, no --eval). Still P2 → human-gated at execution. Used to CONFIRM a
# wapiti reflected-XSS on /admin/* as an actual SSTI (template rendering, not plain echo).
REGISTRY.register(
    ToolSpec(
        id="csp_check",
        version="1.0",
        # P1 — one bounded GET, no payloads. The TLS-check / security-headers
        # equivalent for CSP specifically. SCAN + VALIDATE agents.
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_csp_check,
        # 15s — the shim is one bounded GET (requests `timeout=10` on both connect
        # and read), header parse, and JSON emit. Real cost is <1s. 15× headroom
        # keeps us immune to transient slowness; dropping from 30→15 halves the
        # worst-case stall if a request DOES hang unexpectedly.
        timeout_s=15,
        description="CSP posture evaluator — fetches a URL, parses Content-Security-Policy, "
                    "flags unsafe-inline/eval, wildcards, missing strict-dynamic, missing "
                    "Trusted Types, missing frame-ancestors, object-src issues.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="stored_xss_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_stored_xss_probe,
        # 120s budget: POST (≤10s) + GET (≤10s) + OAST poll (8 × 1s) + process overhead.
        # The OAST poll is the newest cost (blind-XSS detection) — bumped from 60s to
        # give the backend render path time to fire the callback.
        timeout_s=120,
        description="Stored + blind XSS probe — POSTs a dual canary (visible + OAST), "
                    "GETs the view URL, polls interactsh for backend-render callbacks. "
                    "Closes dalfox's blind spot on both the data path and the render path. "
                    "Requires approval.",
    )
)
# Headless stored-XSS verifier: for SPA apps the stored content renders CLIENT-SIDE, so the
# server-reflection probe above can't see it. This one submits (authenticated), then loads
# the view in real headless Chrome with the session injected and confirms on actual sink
# execution — the true-positive counterpart to domxss_verify_probe for the stored flow.
REGISTRY.register(
    ToolSpec(
        id="stored_xss_verify_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_stored_xss_verify_probe,
        # submit (≤12s) × ≤4 payloads + a headless render (≤10s) each + browser startup.
        timeout_s=420,
        description="Headless stored-XSS verifier — submits a payload with the authenticated "
                    "session, renders the view surface in real Chrome (session injected into "
                    "localStorage + cookie), confirms only on actual alert/prompt/confirm "
                    "sink firing. Requires approval.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="recon_fetch",
        version="1.0",
        # P1 — one bounded authenticated GET/POST, no payloads, body truncated
        # to 8 KB in output. The safest primitive we expose to the LLM-driven
        # recon loop: lets the model inspect what's actually on a page (form
        # fields, hrefs, Content-Type, Allow header) before proposing targeted
        # probes, rather than guessing from endpoint URLs alone.
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_recon_fetch,
        timeout_s=20,
        description="Authenticated recon fetch — GET/POST one in-scope URL with the "
                    "admin session cookie, return {status, content_type, allow, body, "
                    "forms, hrefs} as JSON. The LLM uses this to explore the "
                    "authenticated surface and derive targeted probes from real form "
                    "shapes (field names, methods, Content-Types).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="dom_xss_probe",
        version="1.0",
        # P1 — read-only static analysis: fetches pages + same-origin scripts,
        # sends NO payloads. The safest way to confirm fragment/DOM sinks that
        # payload fuzzers and server-side scanners structurally cannot see.
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_dom_xss_probe,
        # 60s: up to 30 pages × (1 page GET + a few same-origin script GETs),
        # each bounded at 10s. Real cost is a few seconds on a small app.
        timeout_s=60,
        description="DOM-XSS probe — static JS taint analysis. Flags a client-"
                    "controlled source (location.hash/search, document.URL/referrer/"
                    "cookie, window.name) flowing into a sink (innerHTML, document.write, "
                    "eval, …). Catches fragment DOM XSS that dalfox and server-side "
                    "scanners miss.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="weak_cred_probe",
        version="1.0",
        # P2 — the probe sends up to 16 auth attempts. Each is a valid
        # single POST (not brute-force stuffing), but it IS trying to
        # authenticate so SCAN+ATTACK only, human-gated by default.
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_weak_cred_probe,
        # 180s budget: 1 baseline + 16 attempts × ~2-5s each ≈ 85s typical;
        # 150s is the probe's own wall budget and we leave 30s of slack
        # for subprocess overhead.
        timeout_s=180,
        description="Weak-credential probe — tries ~16 common default "
                    "pairs (admin/admin, root/root, tomcat/tomcat, "
                    "phpLiteAdmin admin/admin) against a known HTTP "
                    "login form. Confirms a default-cred bug without "
                    "a full brute-force sweep. Bounded, argv-only, P2.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="auth_bypass_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_auth_bypass_probe,
        timeout_s=150,
        description="Authentication bypass probe — tests login forms for "
                    "PHP type juggling (magic hashes), tautology bypasses, "
                    "and forced browsing to auth-gated endpoints. Catches "
                    "logic-layer auth bugs that SQLi and default-cred probes miss.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="auth_lifecycle_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_auth_lifecycle_probe,
        timeout_s=200,
        description="Auth lifecycle probe — tests the FULL auth lifecycle beyond "
                    "login: logout endpoint existence + token invalidation, rate "
                    "limiting on login (25 rapid-fire attempts, checks for 429), "
                    "email enumeration via signup (different error for existing vs "
                    "new email), password change/reset endpoint existence, JWT "
                    "analysis (algorithm, long expiry, localStorage vs cookie), "
                    "and weak password policy at signup. Covers the gaps that "
                    "session_probe and weak_cred_probe do NOT touch.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="webhook_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_webhook_probe,
        timeout_s=100,
        description="Webhook security probe — discovers webhook endpoints "
                    "(/webhooks/*, /hooks/*, /callbacks/*) and tests for missing "
                    "signature verification (sends unsigned payloads, checks if "
                    "accepted or error reveals config state). Catches webhook "
                    "forgery and information disclosure from misconfigured "
                    "webhook integrations (WhatsApp, Stripe, Slack, etc.).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="api_audit_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_api_audit_probe,
        timeout_s=140,
        description="API surface audit — compares security headers between SPA "
                    "shell and API endpoints (CDN header stripping), fingerprints "
                    "backend framework from error responses, checks developer/admin "
                    "endpoint gating, probes API key management (expiration, env "
                    "prefix disclosure), discovers business-logic data exposure "
                    "(subscription/billing/team endpoints), and detects validation "
                    "error enum disclosure. Covers header inconsistency, framework "
                    "disclosure, and business-logic findings that nuclei and "
                    "single-endpoint CSP checks miss.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="stack_fingerprint",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_stack_fingerprint,
        timeout_s=90,
        description="Technology-stack fingerprint — reads the served HTML, the main JS "
                    "bundle, response headers/cookies and a framework 404 to name the "
                    "frontend framework (React/Vue/Angular/…), build tool / meta-framework "
                    "(Vite/Next.js/Nuxt/…), backend (Express+Helmet/PHP/ASP.NET/Django/…), "
                    "web server and fronting WAF, and RECORDS them as one technology_stack "
                    "finding. Drives correct CVE matching and stops wrong-stack guesses. "
                    "Run against the domain and the WAF-bypassed origin. Pass host_header "
                    "when the target is a raw origin IP.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="service_audit",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_service_audit,
        timeout_s=120,
        description="Non-HTTP service posture audit for SMTP (25/465/587), FTP (21), "
                    "POP3/IMAP (110/143/993/995) and DNS (53). Single-shot, non-brute, "
                    "read-only: SMTP VRFY/EXPN user-enumeration differential, open-relay "
                    "test (RCPT only, no DATA — no mail sent), STARTTLS/cleartext-AUTH "
                    "posture; FTP anonymous login + banner; POP/IMAP cleartext-auth + "
                    "banner; DNS zone transfer (AXFR) and open-resolver/recursion. Fills "
                    "the gap where the port scan LISTS these services but never tests "
                    "them — the posture issues reachable once a WAF/CDN is bypassed to "
                    "the origin IP. Pass ports= to limit, domain= for AXFR/EHLO.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="ssrf_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_ssrf_probe,
        timeout_s=120,
        description="SSRF probe — discovers URL input points (AI knowledge base "
                    "URL import, webhook URL config, file import endpoints) and tests "
                    "for server-side request forgery. Submits httpbin.org/get as a "
                    "canary to detect the server fetching arbitrary URLs and to "
                    "reveal the server's origin IP. Also tests for cloud metadata "
                    "access (169.254.169.254). Catches SSRF, origin IP disclosure "
                    "via fetch features, and WAF bypass via leaked server IP.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="access_control_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_access_control_probe,
        timeout_s=120,
        description="Access control probe — tests authorization boundaries: "
                    "unauthenticated access to protected endpoints, admin endpoint "
                    "access as a regular user, team/settings data exposure "
                    "(member emails, roles, plan details), role enumeration via "
                    "invite endpoints, and privilege escalation (member→admin). "
                    "Covers access control gaps that IDOR and CSRF probes miss.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="xxe_probe",
        version="1.0",
        # P2 — the probe sends XML payloads attempting file disclosure
        # (file://, php://filter). Payloads are read-only (never emits
        # system() tags), but ARE sending attack-shaped requests, so
        # SCAN+VALIDATE only, human-gated by default.
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_xxe_probe,
        # 120s budget: 6 payloads × 10s each + subprocess overhead.
        # Each payload stops at first confirmation so typical runs
        # take 10-30s against a vulnerable target.
        timeout_s=120,
        description="XML External Entity (XXE) probe — sends 6 payload "
                    "shapes (SYSTEM entity /etc/passwd, parameter-entity "
                    "blind, PHP base64 filter, SOAP envelope) to a known "
                    "XML-intake endpoint. Confirms file-disclosure XXE "
                    "when the response leaks the target file content. "
                    "Argv-only, bounded, P2.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="yaml_deserialization_probe",
        version="1.0",
        # P2 — the probe sends a payload that TRIGGERS deserialization. The
        # trigger is bounded (time.sleep + os.getcwd; never os.system or file
        # ops), but it still runs code on target, so SCAN+VALIDATE only,
        # human-gated by default.
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_yaml_deser_probe,
        # 60s budget: 3 baseline (~1s) + 2 sleep (~10s each) + 1 getcwd (~1s)
        # + process overhead. Leaves headroom for a slow target.
        timeout_s=60,
        description="YAML deserialization probe — POSTs a !!python/object/apply:"
                    "time.sleep tag to a yaml-accepting endpoint. If the response "
                    "delays ≥5s twice, the loader is unsafe (yaml.load without "
                    "SafeLoader). Confirms the primitive without exploiting it.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="vapt_http_fetch",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_http_fetch,
        timeout_s=30,
        description="Bounded curl fetch for ONE in-scope URL — hardcoded safe flags, "
                    "whitelisted headers, 1MB body cap, 10s wall-clock. Approval required.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="sqli_detect",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_sqli_detect,
        # 5 minutes. Bounded by --technique=BE + --level 1 + --risk 1 + --threads 1 +
        # --timeout 10 --retries 1. A fully-pinned param run usually completes in
        # 15-45s; the budget covers the full-param-sweep case (-p absent) on a slow
        # dev server with 5-10 candidate params.
        timeout_s=300,
        description="SQLi detection on a specific URL/param — bounded sqlmap, NEVER "
                    "--os-shell/--dump/--eval. Sends payloads, requires approval.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="ssti_detect",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_sstimap,
        timeout_s=600,  # worst case: POST + full engine probe (25+ plugins). With an engine hint from httpx tech-detect this finishes in ~30s; the big budget only costs time on truly-blind runs
        description="SSTI detection against a specific URL/param — non-destructive, no "
                    "command execution. Sends payloads, requires approval.",
    )
)
# wapiti is also listed in the catalog (keeps it in the SCAN/VALIDATE agent manifests), but we
# register a built-in here so webvuln can seed unlinked endpoints + tune the crawl; catalog
# `_load()` skips any id already built-in, so this spec is the one that's used.
REGISTRY.register(
    ToolSpec(
        id="wapiti",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_wapiti,
        # 7-minute subprocess kill-switch. Wapiti's own --max-scan-time (240s) and
        # --max-attack-time (60s/module) should make it self-exit well before this,
        # but if a wapiti bug or stuck socket pins the process, this cap keeps the
        # webvuln phase moving. 420 = enough headroom for the 240s self-cap + 180s
        # of post-attack report serialization that wapiti occasionally does.
        timeout_s=420,
        description="Active web vulnerability scanner — sends payloads (gated). Seeds discovered/"
                    "provided endpoints so unlinked routes are tested too.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="zap_baseline",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_zap_baseline,
        timeout_s=600,
        ok_exit_codes=(0, 1, 2),  # zap-baseline: 1=FAIL present, 2=WARN present (not errors)
        description="OWASP ZAP passive baseline scan (no active attacks).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="tls_check",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_testssl,
        timeout_s=300,
        description="TLS configuration check (testssl.sh) on an approved host.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nessus_import",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nessus_import,
        timeout_s=120,
        target_kind="local",
        description="Parse an exported .nessus file from the run workspace (no scanning).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="tenable_scan",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,     # read-only consumption of authorized data
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_tenable,
        timeout_s=150,
        target_kind="network",                   # queried per in-scope host (scope-checked)
        description="Read-only Tenable.sc intel for an in-scope host (no scanning).",
    )
)

# --------------------------------------------------------------------------- #
# Week 4: white-box source static analysis. All operate on the engagement's own
# uploaded source bundle (target_kind="local"); argv-only, no shell. Android/APK
# static analysis is excluded from V2.
# --------------------------------------------------------------------------- #
REGISTRY.register(
    ToolSpec(
        id="semgrep_scan",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["white_box", "gray_box"],
        build_argv=_build_semgrep,
        timeout_s=900,
        target_kind="local",
        description="Semgrep static analysis of the uploaded source (local read only).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="gitleaks_scan",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["white_box", "gray_box"],
        build_argv=_build_gitleaks,
        timeout_s=600,
        target_kind="local",
        description="Gitleaks secret scanning of the uploaded source (local read only).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="dep_audit",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["white_box", "gray_box"],
        build_argv=_build_dep_audit,
        timeout_s=600,
        target_kind="local",
        description="Dependency/advisory audit of the uploaded source (may fetch advisories).",
    )
)
# Deterministic web-parameter probe (open redirect / path traversal / localhost SSRF /
# sensitive-content exposure / XXE on XML intake endpoints). Non-destructive — only sends
# GET + one targeted POST — but it DOES send payloads, so P2 intrusive and human-gated.
# Ships as `workers/bin/vapt-web-probe`; the normalizer parses its JSON findings into
# proof-confirmed observations (via `_PROOF_SOURCE_TOOLS`) when a signature actually matches.
REGISTRY.register(
    ToolSpec(
        id="web_param_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_web_param_probe,
        timeout_s=90,
        description="Deterministic web-param probe (open redirect / LFI / SSRF-local / "
                    "sensitive-content / XXE) on a specific URL — sends payloads, requires approval.",
    )
)
# idor_probe: deterministic Insecure Direct Object Reference check. Needs TWO
# authenticated sessions (operator supplies two credential sets at run creation).
# Rewrites numeric IDs across accounts and compares responses — a 200 with different
# body on user B for user A's object is authz leak. Normalizer parses JSON output
# into proof-confirmed observations when `confirmed=True`.
REGISTRY.register(
    ToolSpec(
        id="idor_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_idor_probe,
        timeout_s=240,
        description="Deterministic IDOR probe — two accounts, numeric-ID path rewriting, "
                    "cross-tenant diff detection. mode=read (default) for GET-based "
                    "view IDOR; mode=delete for POST/DELETE destructive IDOR. "
                    "Requires approval.",
    )
)
# rest_bola_probe: authenticated Broken Object/Function-Level Authorization probe.
# Complements idor_probe (which targets unguessable object TOKENS harvested from a
# user's own listings) by walking the REST surface with ONE low-privilege session:
# collection roots a normal user can read wholesale (/api/Users → every user) and
# object refs it can read/write but does not own (/rest/basket/1). Catches the OWASP
# API1/API5 class that dominates Juice Shop (payment cards, addresses, baskets, …).
# Normalizer: shared {findings,trace} JSON parser.
REGISTRY.register(
    ToolSpec(
        id="rest_bola_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_rest_bola_probe,
        timeout_s=240,
        description="Authenticated REST BOLA / excessive-data-exposure probe — one "
                    "low-priv session vs discovered collection/object endpoints, "
                    "owner-independent multi-tenant detection. mode=read (default) or "
                    "read_write (benign value-preserving PUT authz check). Requires approval.",
    )
)
# jwt_forge_probe: JWT signature-bypass (alg:none / unsigned-token forgery).
# Loads a valid bearer token, forges an alg:none token with the same payload and
# an empty signature, and replays it against a signature-protected endpoint;
# a 2xx proves the signature is not verified (full authentication bypass).
# Differential confirmation (valid 2xx / anon+garbage 401 / forged 2xx).
REGISTRY.register(
    ToolSpec(
        id="jwt_forge_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_jwt_forge_probe,
        timeout_s=120,
        description="JWT signature-bypass probe — forges an alg:none / empty-signature "
                    "token and replays it against a signature-protected endpoint; "
                    "confirms when a public/always-200 endpoint cannot. Requires approval.",
    )
)
# api_exposure_probe: CORS misconfiguration, unauthenticated config/version
# disclosure, and CAPTCHA-answer leak — three lightweight API-surface checks the
# injection/BOLA tiers don't cover. GET-only, discovery-driven, read-only.
REGISTRY.register(
    ToolSpec(
        id="api_exposure_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_api_exposure_probe,
        timeout_s=120,
        description="API-exposure probe — CORS misconfiguration (wildcard/reflected "
                    "origin + credentials), unauthenticated config/version disclosure, "
                    "and CAPTCHA-answer leak. GET-only, read-only.",
    )
)
# sensitive_file_probe: directory listings, confidential/backup/secret files, and the
# poison-null-byte (%2500.<ext>) extension-filter bypass. GET-only, discovery-driven.
REGISTRY.register(
    ToolSpec(
        id="sensitive_file_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_sensitive_file_probe,
        timeout_s=180,
        description="Sensitive-file / directory-listing / null-byte-traversal probe — "
                    "enumerates directory listings and fetches confidential/backup/secret "
                    "files, including the %2500 extension-filter bypass. GET-only.",
    )
)
# dep_audit_probe: software-composition analysis. Fetches dependency manifests
# (incl. backup + %2500 null-byte variants) and matches exact versions against
# the OSV.dev advisory DB. GET-only; offline-safe (manifest still reported if OSV
# is unreachable). Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="dep_audit_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_dep_audit_probe,
        timeout_s=120,
        description="Dependency-audit / SCA probe — retrieves dependency manifests "
                    "(package-lock.json/package.json/requirements.txt/…, incl. backup "
                    "and %2500 null-byte variants) and flags components with known "
                    "OSV.dev advisories. GET-only, offline-safe.",
    )
)
# mass_assign_probe: privilege-escalation via mass-assignment on create/register
# endpoints (attacker sets role/isAdmin/… the UI never exposes). Creates only
# throwaway random accounts. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="mass_assign_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_mass_assign_probe,
        timeout_s=120,
        description="Mass-assignment / privilege-escalation probe — baseline vs "
                    "escalated create on register endpoints, confirms attacker-set "
                    "privileged fields (role/isAdmin/…). Requires approval.",
    )
)
# ssti_wizard_probe: stateful multi-step SSTI extraction. Walks form flows in a
# session, submitting a valid single-engine payload per walk, and captures the
# rendered secret from a later step. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="ssti_wizard_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_ssti_wizard_probe,
        timeout_s=150,
        description="Stateful multi-step SSTI extraction probe — walks form/wizard "
                    "flows and captures a secret rendered from a template payload "
                    "stored in an earlier step (sink reached only via the flow). "
                    "Requires approval.",
    )
)
# sqli_extract_probe: error-based SQLi data extraction + credential reuse. Dumps
# credentials through the DB error channel, then reuses them to log in and read
# protected content. SELECT-only. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="sqli_extract_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_sqli_extract_probe,
        timeout_s=180,
        description="Error-based SQLi data-extraction + credential-reuse probe — "
                    "dumps credentials via the DB error channel (extractvalue/"
                    "updatexml) and reuses them to authenticate and read protected "
                    "content. SELECT-only, read-only. Requires approval.",
    )
)
# mass_update_probe: mass-assignment on an authenticated UPDATE/edit endpoint
# (privileged field the UI never exposes). Only escalates the probe's own object.
# Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="mass_update_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_mass_update_probe,
        timeout_s=150,
        description="Mass-assignment-on-update probe — authenticates, submits "
                    "attacker-set privileged fields (level/role/is_admin/premium) "
                    "to update endpoints, and confirms escalation (own object "
                    "only). Requires approval.",
    )
)
# authz_idor_probe: authenticated zero-asset IDOR. Self-registers a fresh account
# that owns nothing, then reads sibling object ids — any record it can read belongs
# to another principal. GET-only, read-only. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="authz_idor_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_authz_idor_probe,
        timeout_s=150,
        description="Authenticated zero-asset IDOR probe — self-registers a fresh "
                    "account and enumerates object ids; any pre-existing record it "
                    "can read is broken object-level authorization. GET-only, "
                    "read-only. Requires approval.",
    )
)
# impact_probe: proof-of-impact extraction — drives SSTI/SSRF/LFI/cmd-injection/
# direct-exposure with a secret/flag oracle to turn a confirmed-shaped weakness
# into extracted evidence. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="impact_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_impact_probe,
        timeout_s=180,
        description="Proof-of-impact extraction probe — exploits SSTI/SSRF/LFI/"
                    "command-injection/direct-exposure with a flag/secret success "
                    "oracle and captures the extracted secret. Requires approval.",
    )
)
# header_auth_probe: trusted identity/role request-header auth bypass & header IDOR
# (X-UserId/X-Remote-User/X-Role/…). GET-only, read-only. Normalizer: shared shape.
REGISTRY.register(
    ToolSpec(
        id="header_auth_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_header_auth_probe,
        timeout_s=150,
        description="Trusted identity/role header probe — detects auth bypass and "
                    "horizontal IDOR when the app derives identity/role from a "
                    "client-controlled header (X-UserId, X-Remote-User, X-Role, …). "
                    "GET-only, read-only. Requires approval.",
    )
)
# bfla_write_probe: broken object-level authorization on writes. Self-provisions
# two throwaway accounts it owns, then as A writes B's password/profile and
# confirms a real cross-user effect (victim login / object readback). Only touches
# the probe's own accounts. Normalizer: shared {findings,trace}.
REGISTRY.register(
    ToolSpec(
        id="bfla_write_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_bfla_write_probe,
        timeout_s=150,
        description="BFLA cross-user write probe — creates two accounts it owns and "
                    "confirms one can change the other's password/profile (broken "
                    "object-level authorization). Only touches its own accounts. "
                    "Requires approval.",
    )
)
# nosql_body_probe: NoSQL operator injection on REST path ids + JSON write bodies
# (complements nosqli_probe's login-form bypass). Confirms via result-count delta.
REGISTRY.register(
    ToolSpec(
        id="nosql_body_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nosql_body_probe,
        timeout_s=150,
        description="NoSQL operator-injection probe (REST path ids + JSON body "
                    "selectors) — confirms via result/affected-count delta. mode=read "
                    "(safe) or read_write (body mass-effect test). Requires approval.",
    )
)
# auth_takeover_probe: change-password-without-current broken-auth, PROVEN by
# re-login with the new password on a throwaway account. Normalizer: shared shape.
REGISTRY.register(
    ToolSpec(
        id="auth_takeover_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_auth_takeover_probe,
        timeout_s=120,
        description="Account-takeover probe — tests change-password without the current "
                    "password on a throwaway account and proves it by re-login. "
                    "Requires approval.",
    )
)
# url_fetch_probe: SSRF / LFI on server-side URL-fetch fields (image-url, webhook,
# import). Confirms via fetched-content markers or OAST; else reports a candidate surface.
REGISTRY.register(
    ToolSpec(
        id="url_fetch_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_url_fetch_probe,
        timeout_s=150,
        description="SSRF/LFI probe for server-side URL-fetch fields — injects file:// + "
                    "cloud-metadata + OAST URLs, confirms via content markers/OAST. "
                    "Requires approval.",
    )
)
# domxss_verify_probe: headless-Chrome DOM/reflected XSS verifier. Loads the SPA route
# and query params in a real browser, hooks alert/prompt/confirm, confirms only on
# actual sink execution — catches the Angular hash-route DOM-XSS static tools miss.
REGISTRY.register(
    ToolSpec(
        id="domxss_verify_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_domxss_verify_probe,
        timeout_s=420,
        description="Headless-browser DOM/reflected XSS verifier — executes payloads in "
                    "real Chrome (SPA #/search route + query params), confirms on actual "
                    "alert/prompt/confirm sink firing. Requires approval.",
    )
)
# dalfox: XSS fuzzer (reflected + DOM via headless Chrome). Covers the DOM-XSS gap our
# other tools can't see — their observations are server-side-rendered HTML, so a sink in
# `document.innerHTML = location.hash.slice(1)` only surfaces here. The normalizer parses
# dalfox's `--format json` output and promotes a Verified (`V`) hit as a proof-confirmed
# finding (same mechanism as sstimap).
REGISTRY.register(
    ToolSpec(
        id="dalfox",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_dalfox,
        timeout_s=600,
        description="XSS fuzzer (reflected + DOM via headless Chrome) against a specific "
                    "URL — sends payloads, requires approval.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="burp_request",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        # ATTACK only: a PoC request that must always pass the human gate. Allowing the
        # scan/validate agents would let it run auto-approved (signed P1) and ungated.
        allowed_agents=[AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_burp_request,
        timeout_s=120,
        description="Issue one approved request via the Burp proxy (read/request only, "
                    "ATTACK agent, always human-gated).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="poc_screenshot",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_poc_screenshot,
        timeout_s=120,
        description="Capture one screenshot of a confirmed issue as PoC evidence (approved only).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="nosqli_probe",
        version="1.0",
        policy_class=PolicyClass.P2_INTRUSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_nosqli_probe,
        timeout_s=60,
        description="NoSQL injection probe — tests login and query endpoints for MongoDB "
                    "operator injection ($gt/$ne/$regex bypass). Requires approval.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="session_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_session_probe,
        timeout_s=30,
        description="Session security probe — tests for session fixation (cookie not regenerated "
                    "after login) and insecure cookie attributes (missing HttpOnly/Secure/SameSite).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="csrf_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_csrf_probe,
        timeout_s=60,
        description="CSRF validation probe — tests whether state-changing POST endpoints "
                    "actually enforce CSRF token validation (omit/tamper token attacks).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="pii_probe",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_pii_probe,
        timeout_s=60,
        description="Sensitive data exposure probe — scans authenticated page responses for "
                    "PII patterns (SSN, credit cards, password hashes, API keys, private keys).",
    )
)
REGISTRY.register(
    ToolSpec(
        id="ssjs_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_ssjs_probe,
        timeout_s=30,
        description="Server-side JavaScript injection probe — detects eval()/Function() injection "
                    "by sending arithmetic and string-concat payloads into form fields and checking "
                    "whether the server evaluates them.",
    )
)

# ---------------------------------------------------------------------------
# Phase 2 ARTEX integration: vapt_http_probe, vapt_page_fetch, vapt_knowledge_lookup
# ---------------------------------------------------------------------------

# Allowed HTTP methods for vapt_http_probe. GET/HEAD/OPTIONS/POST are P1;
# PUT/DELETE/PATCH escalate to P2 at dispatch time (via policy class override).
_HTTP_PROBE_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"}


def _build_http_probe(args: dict) -> list[str]:
    """Enhanced HTTP probe — LLM-crafted requests with custom method/headers/body.

    Stricter than raw curl but more flexible than vapt_http_fetch: supports all
    standard HTTP methods (PUT/DELETE/PATCH escalate to P2), custom headers from
    the whitelist, request bodies, and follow-redirects.  Scope-locked, shell=False.

    Key safety constraints:
      - URL must be in-scope (same _valid_host check as all tools)
      - No shell metacharacters, no pipe to interpreters
      - Whitelisted headers only (same _HTTP_FETCH_HEADER_RE)
      - 30s wall-clock timeout, 2MB body cap
      - Session cookie injected automatically
    """
    binary = os.environ.get("VAPT_CURL_BIN", "curl")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"vapt_http_probe needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    parsed = urlparse(url)
    if parsed.hostname != target:
        raise ValueError(f"vapt_http_probe url off-scope: {url!r}")

    method = str(args.get("method", "GET")).strip().upper()
    if method not in _HTTP_PROBE_METHODS:
        raise ValueError(f"vapt_http_probe invalid method: {method!r}")

    argv = [
        binary, "-sS", "--max-time", "30", "--max-filesize", "2097152",
        "--no-progress-meter",
        "-A", "vapt-http-probe/1.0",
        "-X", method,
        # Include response headers in output for LLM analysis
        "-i",
        "-w", "\\n--- http_code:%{http_code} content_type:%{content_type} "
              "size:%{size_download}\\n",
    ]

    if args.get("follow_redirects"):
        argv += ["-L", "--max-redirs", "5"]

    data = str(args.get("body", args.get("data", ""))).strip()
    if data:
        _reject_option_like(data)
        if len(data) > 10000:
            raise ValueError("vapt_http_probe body too large (max 10KB)")
        argv += ["--data-raw", data]

    raw_headers = args.get("headers") or []
    if not isinstance(raw_headers, list):
        raise ValueError("vapt_http_probe headers must be a list of strings")
    for h in raw_headers:
        if not isinstance(h, str):
            raise ValueError("vapt_http_probe header entries must be strings")
        _reject_option_like(h)
        if ":" not in h:
            raise ValueError(f"vapt_http_probe header missing ':': {h!r}")
        name, _, value = h.partition(":")
        name = name.strip()
        value = value.strip()
        if not _HTTP_FETCH_HEADER_RE.fullmatch(name):
            raise ValueError(f"vapt_http_probe header name not allowed: {name!r}")
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"vapt_http_probe header value has CR/LF/NUL: {name!r}")
        if len(value) > 1024:
            raise ValueError(f"vapt_http_probe header value too long: {name!r}")
        argv += ["-H", f"{name}: {value}"]

    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]

    argv.append(url)
    return argv


def _build_page_fetch(args: dict) -> list[str]:
    """Simple GET-only page fetch — returns rendered HTML for LLM analysis.

    P0 passive: no payloads, no mutations. The LLM can read a page's content
    to understand its structure, extract endpoints, discover forms, etc.
    """
    binary = os.environ.get("VAPT_CURL_BIN", "curl")
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url:
        scheme = "https" if str(args.get("scheme", "")).lower() == "https" else "https"
        url = f"{scheme}://{target}"
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"vapt_page_fetch needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    parsed = urlparse(url)
    if parsed.hostname != target:
        raise ValueError(f"vapt_page_fetch url off-scope: {url!r}")

    argv = [
        binary, "-sS", "--max-time", "15", "--max-filesize", "1048576",
        "--no-progress-meter",
        "-A", "vapt-page-fetch/1.0",
        "-L", "--max-redirs", "3",
        "-w", "\\n--- http_code:%{http_code} content_type:%{content_type} "
              "size:%{size_download}\\n",
    ]

    _c = _web_login_cookie()
    if _c:
        argv += ["-H", f"Cookie: {_c}"]

    argv.append(url)
    return argv


def _build_knowledge_lookup(args: dict) -> list[str]:
    """Local knowledge lookup — queries embedded MITRE ATT&CK, OWASP WSTG,
    and CWE data. P0 passive, no network access. Returns structured JSON.

    args:
      query — free-text search (e.g. "SQL injection", "CWE-89", "T1190")
      source — optional filter: "mitre", "owasp", "cwe" (default: all)
    """
    shipped = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))),
        "workers", "bin", "vapt-knowledge-lookup",
    )
    binary = shipped if os.path.isfile(shipped) else "vapt-knowledge-lookup"
    query = str(args.get("query", "")).strip()
    if not query:
        raise ValueError("vapt_knowledge_lookup requires a query")
    if len(query) > 500:
        raise ValueError("vapt_knowledge_lookup query too long (max 500 chars)")
    _reject_option_like(query)

    argv = [binary, "--query", query]
    source = str(args.get("source", "")).strip().lower()
    if source in ("mitre", "owasp", "cwe"):
        argv += ["--source", source]
    return argv


def _build_python_probe(args: dict) -> list[str]:
    """Sandboxed Python execution — LLM-authored snippet for security computations.

    P1 low-impact: no network, no filesystem, restricted imports, 30s timeout,
    256MB memory cap. For JWT decode, hash cracking, payload generation, etc.

    args:
      code — Python code string to execute (max 10KB)
    """
    shipped = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))),
        "workers", "bin", "vapt-python-probe",
    )
    binary = shipped if os.path.isfile(shipped) else "vapt-python-probe"
    code = str(args.get("code", "")).strip()
    if not code:
        raise ValueError("vapt_python_probe requires a code snippet")
    if len(code) > 10_000:
        raise ValueError("vapt_python_probe code too large (max 10KB)")
    return [binary, "--code", code]


def _build_browser_fetch(args: dict) -> list[str]:
    """Headless browser fetch — Playwright for JS-rendered content.

    P1 low-impact: read-only GET of an in-scope URL using a headless Chromium
    browser. Returns the fully rendered DOM (after JS execution) for analysis
    of SPAs and JS-heavy targets that curl-based fetches miss.

    args:
      url      — full http(s) URL (must be in-scope)
      wait_ms  — optional ms to wait after load for JS to settle (default 2000, max 10000)
    """
    shipped = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))),
        "workers", "bin", "vapt-browser-fetch",
    )
    binary = shipped if os.path.isfile(shipped) else "vapt-browser-fetch"
    target = _valid_host(str(args["target"]))
    url = str(args.get("url", "")).strip()
    if not url:
        url = f"https://{target}"
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError(f"vapt_browser_fetch needs a full http(s) url: {url!r}")
    _reject_option_like(url)
    parsed = urlparse(url)
    if parsed.hostname != target:
        raise ValueError(f"vapt_browser_fetch url off-scope: {url!r}")

    argv = [binary, "--url", url]

    wait_ms = int(args.get("wait_ms", 2000))
    wait_ms = max(0, min(wait_ms, 10_000))
    argv += ["--wait-ms", str(wait_ms)]

    # Authenticated XHR-capture discovery mode. capture_xhr / crawl_links /
    # auth_storage_key are non-sensitive (safe in the plan). The token + cookie are
    # read from the environment at BUILD time (never in args/digest/ledger), same as
    # the cookie handling elsewhere.
    if args.get("capture_xhr"):
        argv += ["--capture-xhr"]
        cl = int(args.get("crawl_links", 0) or 0)
        if cl > 0:
            argv += ["--crawl-links", str(max(0, min(cl, 25)))]
        storage_key = str(args.get("auth_storage_key", "")).strip()
        if storage_key and all(c not in storage_key for c in ("\r", "\n", "\x00", " ")):
            argv += ["--auth-storage-key", storage_key]
        tok = os.environ.get("VAPT_WEB_LOGIN_TOKEN", "").strip()
        cookie_env = os.environ.get("VAPT_WEB_LOGIN_COOKIE", "").strip()
        if not tok and cookie_env.startswith("Authorization=Bearer "):
            tok = cookie_env.split("Bearer ", 1)[1].strip()
        if tok and all(c not in tok for c in ("\r", "\n", "\x00", " ")):
            argv += ["--auth-token", tok]
        elif cookie_env and not cookie_env.startswith("Authorization=") \
                and all(c not in cookie_env for c in ("\r", "\n", "\x00")):
            argv += ["--cookie", cookie_env]

    return argv


REGISTRY.register(
    ToolSpec(
        id="vapt_python_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE, AgentRole.ATTACK,
                        AgentRole.ANALYSIS],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_python_probe,
        timeout_s=45,
        target_kind="local",
        description="Sandboxed Python execution — runs a small LLM-authored snippet for "
                    "security computations (JWT decode, hash cracking, payload gen, encoding). "
                    "Restricted imports, no filesystem, no network, 30s timeout, 256MB memory.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="vapt_browser_fetch",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_browser_fetch,
        # The script runs to a ~80s internal wall-clock budget (nav 15s + settle +
        # a bounded same-origin crawl in capture_xhr mode). The broker timeout sits a
        # margin above that so the script returns and tears its browser down cleanly;
        # if it ever overruns, the broker reaps the whole process group. The old 30s
        # ceiling guaranteed a mid-crawl kill (and a leaked Chromium) on every crawl.
        timeout_s=95,
        description="Headless browser fetch — Playwright Chromium renders JS-heavy pages "
                    "and returns the full DOM. For SPAs and targets where curl misses content.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="vapt_http_probe",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN, AgentRole.VALIDATE, AgentRole.ATTACK],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_http_probe,
        timeout_s=45,
        description="Enhanced HTTP probe — LLM-crafted requests with custom method, "
                    "headers, and body. Scope-locked, whitelisted headers, 30s timeout. "
                    "GET/HEAD/OPTIONS/POST are P1; PUT/DELETE/PATCH escalate to P2.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="vapt_page_fetch",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_page_fetch,
        timeout_s=20,
        description="Passive page fetch — simple GET returning the full page HTML "
                    "for LLM analysis. Follows redirects (max 3). No payloads.",
    )
)
REGISTRY.register(
    ToolSpec(
        id="vapt_knowledge_lookup",
        version="1.0",
        policy_class=PolicyClass.P0_PASSIVE,
        allowed_agents=[
            AgentRole.RECON, AgentRole.SCAN, AgentRole.VALIDATE,
            AgentRole.ATTACK, AgentRole.ANALYSIS,
        ],
        supported_modes=["black_box", "gray_box", "white_box"],
        build_argv=_build_knowledge_lookup,
        timeout_s=10,
        target_kind="local",
        description="Local knowledge lookup — queries embedded MITRE ATT&CK, OWASP WSTG, "
                    "and CWE data for technique IDs, weakness descriptions, and test guidance.",
    )
)
