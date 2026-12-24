"""Regression: on timeout the broker must reap the tool's ENTIRE process group, not
just the direct child. A tool that spawns a headless browser (Playwright / chromedp)
would otherwise orphan that browser — reparented to init, it leaks ~200 MB forever and
eventually OOM-kills the worker (observed 2026-12-23: ~90 orphaned Chrome trees, 8.7 GB
of swap, three runs failed via watchdog give-up).

This drives a real subprocess that forks a long-lived grandchild into the same process
group, then asserts the broker's group reap kills the grandchild too."""
from __future__ import annotations

import os
import signal
import sys
import time

import pytest

from vapt_tools import REGISTRY
from vapt_tools.broker import ToolBroker
from vapt_tools.registry import PolicyClass, ToolSpec
from vapt_domain.enums import AgentRole


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


@pytest.mark.skipif(os.name != "posix", reason="process-group reap is POSIX-only")
def test_timeout_reaps_whole_process_group(tmp_path, monkeypatch):
    # A tiny tool that spawns a detached-looking grandchild (in the SAME process group,
    # as a leaked browser would be) which writes its PID and then sleeps far past the
    # broker timeout. The parent also sleeps so the broker hits its timeout.
    marker = tmp_path / "grandchild.pid"
    script = tmp_path / "leaky_tool.py"
    script.write_text(
        "import os, sys, time\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        f"    open({str(marker)!r}, 'w').write(str(os.getpid()))\n"
        "    time.sleep(120)\n"  # grandchild outlives the broker timeout unless reaped
        "    os._exit(0)\n"
        "time.sleep(120)\n"      # parent also hangs → broker times out
    )

    spec = ToolSpec(
        id="_leaky_test_tool",
        version="1.0",
        policy_class=PolicyClass.P1_LOW_IMPACT,
        allowed_agents=[AgentRole.SCAN],
        supported_modes=["black_box"],
        build_argv=lambda args: [sys.executable, str(script)],
        timeout_s=1,  # trip the timeout fast
        target_kind="local",
        description="test-only leaky tool",
    )
    REGISTRY.register(spec)
    try:
        res = ToolBroker(REGISTRY).execute("_leaky_test_tool", {"target": "x"})
        assert res.outcome == "failed"
        assert res.observations == [{"note": "timeout"}]

        # The grandchild must have been reaped by the group kill.
        assert marker.exists(), "grandchild never started"
        gc_pid = int(marker.read_text().strip())
        deadline = time.monotonic() + 10
        while _pid_alive(gc_pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        alive = _pid_alive(gc_pid)
        if alive:  # clean up before failing so we don't leak the test process
            try:
                os.kill(gc_pid, signal.SIGKILL)
            except Exception:
                pass
        assert not alive, f"grandchild {gc_pid} survived the broker timeout — group not reaped"
    finally:
        REGISTRY._tools.pop("_leaky_test_tool", None)
