"""`vapt-service-audit` — the non-HTTP service posture probe (SMTP/FTP/POP/IMAP/DNS).

The port scan lists these services as open but never tests them; this worker fills that
gap with safe, single-shot checks. Here we exercise the SMTP logic (VRFY user-enumeration
differential, open-relay detection via RCPT, no-STARTTLS) against an in-memory fake socket,
and confirm the output normalizes into findings through the generic probe normalizer.
"""
from __future__ import annotations

import json
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_agents.normalize import normalize
from vapt_tools import REGISTRY

_WORKER = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "workers", "bin", "vapt-service-audit",
)
sa = SourceFileLoader("vapt_service_audit", _WORKER).load_module()


class _FakeSMTP:
    """A scripted SMTP peer: maps a sent command prefix → canned reply."""
    def __init__(self, script: dict[str, str], banner="220 mail.test ESMTP Postfix (Ubuntu)\r\n"):
        self._script = script
        self._pending = banner
        self.sent: list[str] = []

    def settimeout(self, _):  # noqa: D401
        pass

    def sendall(self, data: bytes):
        line = data.decode("latin-1").strip()
        self.sent.append(line)
        for prefix, reply in self._script.items():
            if line.upper().startswith(prefix.upper()):
                self._pending = reply
                return
        self._pending = "500 unknown\r\n"

    def recv(self, _n: int) -> bytes:
        out, self._pending = self._pending, ""
        return out.encode("latin-1")

    def close(self):
        pass


def test_code_parsing():
    assert sa._code("250-mail\r\n250 OK") == "250"
    assert sa._code("550 no such user") == "550"
    assert sa._code("garbage") == ""


def test_smtp_vrfy_enumeration_differential(monkeypatch):
    # bogus user → 550, postmaster → 252  ⇒  enumeration
    fake = _FakeSMTP({
        "EHLO": "250-mail.test\r\n250 VRFY\r\n",
        "VRFY nx-": "550 5.1.1 User unknown\r\n",
        "VRFY postmaster": "252 2.0.0 postmaster\r\n",
        "RSET": "250 OK\r\n", "MAIL FROM": "250 OK\r\n",
        "RCPT TO": "454 4.7.1 relay denied\r\n", "QUIT": "221 Bye\r\n",
    })
    monkeypatch.setattr(sa, "_connect", lambda *a, **k: fake)
    findings, trace = [], []
    sa._audit_smtp("1.2.3.4", 25, "test", findings, trace)
    types = {f["type"] for f in findings}
    assert "smtp_user_enumeration" in types
    assert "smtp_open_relay" not in types               # RCPT 454 ⇒ no relay (no FP)


def test_smtp_open_relay_flagged(monkeypatch):
    fake = _FakeSMTP({
        "EHLO": "250-mail.test\r\n250 STARTTLS\r\n",
        "VRFY": "502 not implemented\r\n",
        "RSET": "250 OK\r\n", "MAIL FROM": "250 OK\r\n",
        "RCPT TO": "250 2.1.5 Ok\r\n", "QUIT": "221 Bye\r\n",
    })
    monkeypatch.setattr(sa, "_connect", lambda *a, **k: fake)
    findings, trace = [], []
    sa._audit_smtp("1.2.3.4", 25, "test", findings, trace)
    relay = [f for f in findings if f["type"] == "smtp_open_relay"]
    assert relay and relay[0]["severity"] == "critical"
    # RCPT only — the probe must NEVER send a message body
    assert not any(c.strip().upper() == "DATA" for c in fake.sent)


def test_smtp_no_starttls_flagged(monkeypatch):
    fake = _FakeSMTP({
        "EHLO": "250-mail.test\r\n250 AUTH PLAIN\r\n",      # no STARTTLS advertised
        "VRFY": "502 no\r\n", "RSET": "250 OK\r\n",
        "MAIL FROM": "250 OK\r\n", "RCPT TO": "454 denied\r\n", "QUIT": "221 Bye\r\n",
    })
    monkeypatch.setattr(sa, "_connect", lambda *a, **k: fake)
    findings, trace = [], []
    sa._audit_smtp("1.2.3.4", 587, "test", findings, trace)
    assert "smtp_no_starttls" in {f["type"] for f in findings}


def test_closed_service_is_graceful(monkeypatch):
    monkeypatch.setattr(sa, "_connect", lambda *a, **k: None)   # nothing listening
    rc = sa.main(["--target", "203.0.113.9", "--ports", "25,21,143"])
    assert rc == 0


def test_output_normalizes_to_findings():
    sample = json.dumps({"findings": [
        {"type": "smtp_user_enumeration", "severity": "low",
         "url": "smtp://1.2.3.4:25", "evidence": "VRFY diff", "confirmed": True},
        {"type": "ftp_anonymous_access", "severity": "medium",
         "url": "ftp://1.2.3.4:21", "evidence": "anon 230", "confirmed": True},
    ], "trace": []})
    obs = normalize("service_audit", [{"stdout": sample}])
    assert len(obs) == 2
    assert {o.severity for o in obs} == {"low", "medium"}
    assert any("smtp_user_enumeration" in o.title for o in obs)


def test_admin_panel_webmin_flagged(monkeypatch):
    # MiniServ on :10000 == Webmin — the exact exposure the origin pivot was missing.
    monkeypatch.setattr(sa, "_tcp_open", lambda *a, **k: True)
    monkeypatch.setattr(sa, "_raw_http_get", lambda *a, **k: {
        "status": "200", "server": "MiniServ", "title": "Login to Webmin",
        "hdrs": "http/1.0 200 ok\r\nserver: miniserv\r\n", "body": "<title>Login to Webmin</title>",
    })
    finding, trace_row = sa._audit_admin_panel("1.2.3.4", 10000, "ex.com")
    assert finding is not None
    assert finding["type"] == "exposed_admin_panel"
    assert finding["severity"] == "high"
    assert "10000" in finding["url"]
    assert "Webmin" in finding["evidence"]


def test_admin_panel_elasticsearch_unauth_is_critical(monkeypatch):
    monkeypatch.setattr(sa, "_tcp_open", lambda *a, **k: True)
    monkeypatch.setattr(sa, "_raw_http_get", lambda *a, **k: {
        "status": "200", "server": "", "title": "",
        "hdrs": "http/1.0 200 ok\r\n", "body": '{"cluster_name":"prod","lucene_version":"9.1"}',
    })
    finding, _ = sa._audit_admin_panel("1.2.3.4", 9200, "ex.com")
    assert finding is not None and finding["severity"] == "critical"


def test_admin_panel_spa_shell_not_flagged(monkeypatch):
    # An SPA/app served on an alt port (3000) must NOT trip the panel detector — this is
    # the catch-all false-positive class (/uploads/* returned the SPA shell on jawibly).
    monkeypatch.setattr(sa, "_tcp_open", lambda *a, **k: True)
    monkeypatch.setattr(sa, "_raw_http_get", lambda *a, **k: {
        "status": "200", "server": "nginx", "title": "Jawibly — WhatsApp Inbox",
        "hdrs": "http/1.0 200 ok\r\nserver: nginx\r\n",
        "body": "<!doctype html><title>Jawibly — WhatsApp Inbox</title><div id=root></div>",
    })
    finding, trace_row = sa._audit_admin_panel("1.2.3.4", 3000, "ex.com")
    assert finding is None          # no product signature → no finding
    assert trace_row is not None    # but still traced


def test_admin_panel_closed_port_skipped(monkeypatch):
    monkeypatch.setattr(sa, "_tcp_open", lambda *a, **k: False)
    called = {"http": False}
    def _boom(*a, **k):
        called["http"] = True
        return None
    monkeypatch.setattr(sa, "_raw_http_get", _boom)
    finding, trace_row = sa._audit_admin_panel("1.2.3.4", 10000, "ex.com")
    assert finding is None and trace_row is None
    assert called["http"] is False  # pre-check skipped the HTTP cost


def test_registered_p1_and_argv_safe():
    spec = REGISTRY.get("service_audit")
    assert spec.policy_class.name.startswith("P1")       # auto-runs under a signed profile
    argv = spec.build_argv({"target": "1.2.3.4", "ports": "25,53", "domain": "ex.com"})
    assert argv[-4:] == ["--ports", "25,53", "--domain", "ex.com"]
    with pytest.raises(ValueError):
        spec.build_argv({"target": "1.2.3.4", "ports": "25 && reboot"})
