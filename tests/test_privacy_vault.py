"""Privacy vault: tokenize sensitive values out of prompts, rehydrate at the exec boundary,
re-tokenize tool output. Plus the opt-in gateway + broker integration points."""
from __future__ import annotations

from vapt_llm import LLMGateway, ModelProfileConfig, PrivacyVault
from vapt_llm.gateway import GatewayResponse


def test_tokenize_rehydrate_roundtrip():
    v = PrivacyVault()
    v.register("SuperSecret123", "CRED")
    text = ("Target http://10.0.0.5/admin on host app.example.com, "
            "contact admin@example.com, password SuperSecret123")
    tok = v.tokenize(text)
    for leaked in ("10.0.0.5", "app.example.com", "admin@example.com", "SuperSecret123",
                   "http://10.0.0.5/admin"):
        assert leaked not in tok
    assert "URL_001" in tok and "HOST_001" in tok and "EMAIL_001" in tok and "CRED_001" in tok
    # Rehydrate restores the originals.
    back = v.rehydrate(tok)
    assert "app.example.com" in back and "SuperSecret123" in back


def test_deterministic_placeholders():
    v = PrivacyVault()
    a = v.tokenize("host web.corp.local and web.corp.local again")
    assert a.count("HOST_001") == 2          # same value → same placeholder
    b = v.tokenize("web.corp.local")
    assert "HOST_001" in b                    # stable across calls


def test_filenames_not_tokenized_as_hosts():
    v = PrivacyVault()
    out = v.tokenize("edit config.py and main.js")
    assert "config.py" in out and "main.js" in out
    assert "HOST_" not in out


def test_retokenize_output_strips_ansi():
    v = PrivacyVault()
    v.tokenize("10.0.0.5")                     # learn the value
    colored = "\x1b[31m10.0.0.5\x1b[0m is up"
    masked = v.retokenize_output(colored)
    assert "10.0.0.5" not in masked and "IP_001" in masked


def test_rehydrate_args_recurses():
    v = PrivacyVault()
    v.tokenize("https://target.example.com")   # → URL_001
    args = {"url": "URL_001", "headers": ["X: URL_001"], "n": 5}
    out = v.rehydrate_args(args)
    assert out["url"] == "https://target.example.com"
    assert out["headers"][0] == "X: https://target.example.com"
    assert out["n"] == 5                        # non-strings untouched


def test_gateway_tokenizes_before_send(monkeypatch):
    v = PrivacyVault()
    g = LLMGateway({"p": ModelProfileConfig(profile_id="p", provider="ollama", model_id="m")},
                   vault=v)
    captured: dict = {}

    def _fake_once(self, cfg, messages, schema):
        captured["messages"] = messages
        return GatewayResponse(text="ok", parsed=None, profile_id="p", provider="ollama",
                               model_id="m", finish_reason="stop", usage={}, latency_ms=1,
                               trace_id="t")

    monkeypatch.setattr(LLMGateway, "_invoke_once", _fake_once)
    g.invoke("p", [{"role": "user", "content": "scan http://10.0.0.5/admin for issues"}])
    sent = captured["messages"][0]["content"]
    assert "10.0.0.5" not in sent and "http://10.0.0.5/admin" not in sent
    assert "URL_001" in sent


def test_broker_rehydrates_args():
    from vapt_tools import REGISTRY
    from vapt_tools.broker import ToolBroker
    v = PrivacyVault()
    v.tokenize("scanme.example.com")           # → HOST_001
    b = ToolBroker(REGISTRY, vault=v)
    assert b._rehydrate({"target": "HOST_001"}) == {"target": "scanme.example.com"}
    # Without a vault the args pass through unchanged.
    assert ToolBroker(REGISTRY)._rehydrate({"target": "HOST_001"}) == {"target": "HOST_001"}
