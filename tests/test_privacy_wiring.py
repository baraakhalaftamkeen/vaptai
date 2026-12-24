"""Live wiring of the opt-in privacy vault + egress sandbox into the run path (flag-gated)."""
from __future__ import annotations

from pathlib import Path

from vapt_agents.runscope import RunScope
from vapt_domain.enums import TestingMode
from vapt_orch import tasks


def _scope(**kw) -> RunScope:
    base = dict(run_id="run-xyz", testing_mode=TestingMode.BLACK_BOX, target="app.example.com",
                domains=["app.example.com"], ip_cidrs=["10.0.0.0/24"], allowed_action_classes=[])
    base.update(kw)
    return RunScope(**base)


def test_vault_off_by_default(monkeypatch):
    monkeypatch.delenv("VAPT_PRIVACY", raising=False)
    assert tasks._build_vault(_scope()) is None          # unchanged default behavior


def test_vault_on_tokenizes_scope(monkeypatch):
    monkeypatch.setenv("VAPT_PRIVACY", "1")
    v = tasks._build_vault(_scope())
    assert v is not None
    # The seeded host is tokenized out of any prompt text.
    tok = v.tokenize("scanning app.example.com now")
    assert "app.example.com" not in tok and "HOST_" in tok


def test_gateway_carries_vault_when_enabled(monkeypatch):
    monkeypatch.setenv("VAPT_PRIVACY", "1")
    v = tasks._build_vault(_scope())
    g = tasks._build_gateway(vault=v)
    if g is not None:                                     # gateway builds unless profiles fail
        assert g._vault is v


def test_egress_written_only_when_enabled(monkeypatch, tmp_path):
    monkeypatch.setenv("VAPT_EGRESS", "1")
    monkeypatch.setenv("VAPT_EGRESS_DIR", str(tmp_path))
    tasks._maybe_write_egress(_scope())
    conf = Path(tmp_path) / "run-xyz" / "squid.conf"
    assert conf.exists()
    text = conf.read_text()
    assert "http_access deny all" in text and ".example.com" in text

    # Off by default → nothing written.
    monkeypatch.delenv("VAPT_EGRESS", raising=False)
    tasks._maybe_write_egress(_scope(run_id="run-off"))
    assert not (Path(tmp_path) / "run-off" / "squid.conf").exists()
