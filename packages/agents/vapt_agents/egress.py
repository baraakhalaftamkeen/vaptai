"""Per-run network egress allowlist, generated from RunScope (ported from PENSIEVE's
SCOPE.md -> squid allowlist).

Scope is already enforced in code (the policy engine + argv broker), but that is a single
layer: a bug, a misbuilt argv, or a prompt-injected tool arg could still reach out. This
module projects the same RunScope onto the NETWORK layer so the toolchain has no route to
anything out of scope — defense in depth. The toolbox container runs on an internal network
whose only way out is a squid proxy whose allowlist is this config; everything else is
default-deny, independent of the application code.

Deterministic and testable. The compose sidecar + hardened toolbox that consume this live in
infra/egress/ and are opt-in (the default run path is unchanged).
"""
from __future__ import annotations

import ipaddress

from .runscope import RunScope

# When the engagement specified no ports, allow only the standard web ports rather than
# fabricating a wide range — a scan of other ports needs them put in scope explicitly.
_DEFAULT_WEB_PORTS = ("80", "443")


def _squid_domain(d: str) -> str | None:
    """Normalize one scope domain to a squid ``dstdomain`` entry that covers it and its
    subdomains. ``*.foo`` and bare ``foo`` both become ``.foo``."""
    d = (d or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if not d or "/" in d or " " in d:
        return None
    return "." + d


def _cidr(entry: str) -> str | None:
    """Normalize an IP or CIDR to canonical CIDR form (single IP -> /32), or None if invalid."""
    entry = (entry or "").strip()
    if not entry:
        return None
    try:
        if "/" in entry:
            return str(ipaddress.ip_network(entry, strict=False))
        return str(ipaddress.ip_network(f"{entry}/32", strict=False))
    except ValueError:
        return None


def _ports(allowed_ports: str, target_type: str) -> list[str]:
    """Scope ports as squid ``port`` acl tokens. Empty scope -> standard web ports only
    (no fabricated wide range)."""
    out: list[str] = []
    for tok in (allowed_ports or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        if "-" in tok:
            lo, _, hi = tok.partition("-")
            if lo.strip().isdigit() and hi.strip().isdigit():
                out.append(f"{int(lo)}-{int(hi)}")
        elif tok.isdigit():
            out.append(str(int(tok)))
    if not out:
        out = list(_DEFAULT_WEB_PORTS)
    # Dedup, preserve order.
    seen: set[str] = set()
    return [p for p in out if not (p in seen or seen.add(p))]


def build_allowlist(scope: RunScope) -> dict:
    """Structured egress allowlist derived from a run's scope."""
    domains = sorted({_squid_domain(d) for d in scope.domains} - {None})
    cidrs = sorted({_cidr(c) for c in scope.ip_cidrs} - {None})
    # A wildcard engagement's base domain is in scope too.
    if getattr(scope, "wildcard_base", ""):
        wb = _squid_domain(scope.wildcard_base)
        if wb and wb not in domains:
            domains.append(wb)
            domains.sort()
    return {
        "domains": domains,
        "cidrs": cidrs,
        "ports": _ports(scope.allowed_ports, scope.target_type),
    }


def render_squid_conf(scope: RunScope) -> str:
    """Render a default-deny squid.conf that permits egress ONLY to the run's scope. With no
    in-scope hosts at all it denies everything (fail-closed)."""
    al = build_allowlist(scope)
    lines = [
        f"# AUTO-GENERATED egress allowlist for run {scope.run_id} — default-deny.",
        "# Edit the engagement scope, not this file; it is regenerated per run.",
        "http_port 3128",
        "acl CONNECT method CONNECT",
    ]
    port_acl = " ".join(al["ports"])
    lines.append(f"acl scope_ports port {port_acl}")
    allow_clauses: list[str] = []
    if al["domains"]:
        lines.append("acl scope_domains dstdomain " + " ".join(al["domains"]))
        allow_clauses.append("scope_domains")
    if al["cidrs"]:
        lines.append("acl scope_cidrs dst " + " ".join(al["cidrs"]))
        allow_clauses.append("scope_cidrs")
    for clause in allow_clauses:
        lines.append(f"http_access allow {clause} scope_ports")
    # Everything not explicitly allowed above is denied.
    lines.append("http_access deny all")
    return "\n".join(lines) + "\n"


def write_run_egress_conf(scope: RunScope, out_path: str) -> str:
    """Write the generated squid.conf for a run to disk; returns the path."""
    from pathlib import Path
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_squid_conf(scope), encoding="utf-8")
    return str(p)
