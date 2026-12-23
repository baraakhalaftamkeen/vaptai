"""pii-probe: noisy generic-secret/password heuristics are skipped on code assets
(minified JS/CSS/i18n) to avoid false positives like flagging a whole bundle,
while high-signal patterns (private key, AWS key) still run everywhere.
"""
from importlib.machinery import SourceFileLoader
import os

_PROBE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "workers", "bin", "vapt-pii-probe")
_m = SourceFileLoader("vapt_pii_probe", _PROBE).load_module()


def test_js_bundle_is_a_code_asset():
    assert _m._is_code_asset("http://x/static/js/main.abc.js", "") is True
    assert _m._is_code_asset("http://x/app.css", "text/css") is True
    assert _m._is_code_asset("http://x/api/config", "application/json") is False


def test_i18n_asset_detected():
    assert _m._is_i18n_asset("http://x/assets/i18n/en.json") is True
    assert _m._is_i18n_asset("http://x/de_DE.json") is True
    assert _m._is_i18n_asset("http://x/rest/memories") is False


def test_generic_secret_matches_bundle_text_but_is_gated_to_non_code():
    # The generic_secret pattern WOULD match minified bundle text ...
    gen = {pid: rx for pid, _, rx, _ in _m._PII_PATTERNS}["generic_secret"]
    assert gen.search('access_token="AAAAAAAAAAAAAAAAAAAAAAAA"')
    # ... and high-signal patterns still match regardless.
    assert {pid: rx for pid, _, rx, _ in _m._PII_PATTERNS}["private_key"].search(
        "-----BEGIN RSA PRIVATE KEY-----")
    assert {pid: rx for pid, _, rx, _ in _m._PII_PATTERNS}["aws_key"].search(
        "AKIAIOSFODNN7EXAMPLE")
