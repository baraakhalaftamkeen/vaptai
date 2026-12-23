"""Per-run egress allowlist generated from RunScope (defense-in-depth, #14)."""
from __future__ import annotations

from vapt_agents.egress import build_allowlist, render_squid_conf
from vapt_agents.runscope import RunScope
from vapt_domain.enums import TestingMode


def _scope(**kw) -> RunScope:
    base = dict(run_id="r1", testing_mode=TestingMode.BLACK_BOX, target="example.com",
                domains=["example.com"], ip_cidrs=[], allowed_action_classes=[])
    base.update(kw)
    return RunScope(**base)


def test_build_allowlist_normalizes_domains_cidrs_ports():
    al = build_allowlist(_scope(
        domains=["example.com", "*.api.example.com"],
        ip_cidrs=["10.0.0.5", "192.168.1.0/24"],
        allowed_ports="80,443,8080"))
    assert al["domains"] == [".api.example.com", ".example.com"]
    assert al["cidrs"] == ["10.0.0.5/32", "192.168.1.0/24"]
    assert al["ports"] == ["80", "443", "8080"]


def test_empty_ports_default_to_web_only():
    assert build_allowlist(_scope(allowed_ports=""))["ports"] == ["80", "443"]


def test_port_range_preserved():
    assert build_allowlist(_scope(allowed_ports="1-1024"))["ports"] == ["1-1024"]


def test_wildcard_base_included():
    al = build_allowlist(_scope(domains=["app.example.com"], is_wildcard=True,
                                wildcard_base="example.com"))
    assert ".example.com" in al["domains"]


def test_squid_conf_is_default_deny_with_scope_allows():
    conf = render_squid_conf(_scope(domains=["example.com"], ip_cidrs=["10.0.0.0/24"],
                                    allowed_ports="443"))
    assert "acl scope_domains dstdomain .example.com" in conf
    assert "acl scope_cidrs dst 10.0.0.0/24" in conf
    assert "acl scope_ports port 443" in conf
    assert "http_access allow scope_domains scope_ports" in conf
    assert conf.rstrip().endswith("http_access deny all")   # default-deny last


def test_no_scope_hosts_fails_closed():
    conf = render_squid_conf(_scope(domains=[], ip_cidrs=[]))
    assert "http_access allow" not in conf        # nothing permitted
    assert "http_access deny all" in conf          # everything denied
