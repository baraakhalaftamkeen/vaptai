"""Can't-finish feasibility gate (#13) + output truncation marker (#12)."""
from __future__ import annotations

from vapt_tools import REGISTRY
from vapt_tools.broker import ToolBroker, _clip_output
from vapt_tools.feasibility import classify_feasibility


def test_unbounded_brute_is_blocked_with_remediation():
    v = classify_feasibility("hydra", {"wordlist": "rockyou.txt", "target": "10.0.0.1"})
    assert v["ok"] is False and v["label"] == "wont_finish"
    assert v["instead"]                      # names a concrete alternative


def test_bounded_brute_is_allowed():
    v = classify_feasibility("hydra", {"wordlist": "rockyou.txt", "max_attempts": 100})
    assert v["ok"] is True


def test_non_brute_tool_is_not_blocked():
    # A non-brute tool is never blocked by this gate, even if args mention a big list.
    assert classify_feasibility("nmap_service_scan", {"note": "rockyou"})["ok"] is True


def test_small_list_brute_is_allowed():
    assert classify_feasibility("hydra", {"wordlist": "top10-default-creds.txt"})["ok"] is True


def test_broker_short_circuits_infeasible():
    # Runs before registry lookup, so an unbounded brute never reaches a subprocess.
    res = ToolBroker(REGISTRY).execute("hydra", {"wordlist": "rockyou.txt", "target": "x"})
    assert res.outcome == "failed"
    assert res.observations[0]["feasibility"] == "blocked"
    assert "not run" in res.observations[0]["note"]


def test_clip_output_marks_truncation():
    assert _clip_output("abcdef", 3) == ("abc", True, 6)
    assert _clip_output("abc", 10) == ("abc", False, 3)
    assert _clip_output(None, 5) == ("", False, 0)
