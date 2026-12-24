"""The broker must never give a tool an interactive stdin — a scanner that tries to
prompt (a sudo password behind a docker wrapper, say) would otherwise hang the worker
until the tool timeout. It should get EOF and fail fast instead.

It must also run each tool as the leader of its OWN process group
(``start_new_session=True``) so a timeout can reap the whole subtree — a tool that
spawns a headless browser (Playwright / chromedp) otherwise orphans that browser,
which leaks ~200 MB forever and eventually OOM-kills the worker."""
from __future__ import annotations

import subprocess

from vapt_tools import REGISTRY
from vapt_tools import broker as bmod
from vapt_tools.broker import ToolBroker


def test_subprocess_runs_with_devnull_stdin_in_own_process_group(monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        pid = 4242

        def communicate(self, timeout=None):
            return ("ok", "")

    def fake_popen(argv, **kwargs):
        seen.update(kwargs)
        return _Proc()

    monkeypatch.setattr(bmod.shutil, "which", lambda b: "/usr/bin/" + b)
    monkeypatch.setattr(bmod.subprocess, "Popen", fake_popen)

    ToolBroker(REGISTRY).execute("nmap_service_scan", {"target": "x", "ports": "80"})
    assert seen.get("stdin") is subprocess.DEVNULL
    assert seen.get("shell") is False            # still never a shell
    assert seen.get("start_new_session") is True  # own process group → reapable subtree
