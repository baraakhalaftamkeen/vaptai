"""Tool broker: executes an authorized action in a constrained subprocess.

Shell is disabled (argv array, never a command string). A stable idempotency key is
derived from run/task/tool/target/args so queue retries or graph replay reuse it.
In beta this runs the tool locally with a timeout; the isolation story (Docker
workers, egress deny) lands with the Week 2 execution slice.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
from datetime import UTC, datetime

from vapt_domain.schemas import ToolResult

from . import throttle
from .registry import ToolRegistry, ToolSpec

# Grace window between SIGTERM and SIGKILL when reaping a timed-out tool. We've
# already waited the full tool timeout, so this is short — just enough for a
# well-behaved tool (Playwright, a chromedp-based Go tool like dalfox) to catch
# the term signal and close its headless browser cleanly via CDP. Tunable.
_GROUP_TERM_GRACE_S = int(os.environ.get("VAPT_TOOL_TERM_GRACE_SECONDS", "5"))


def _reap_process_group(proc: "subprocess.Popen") -> None:
    """Tear down a tool's ENTIRE process group — SIGTERM, short grace, then SIGKILL.

    Tools such as ``dalfox``, ``katana -headless`` and ``vapt_browser_fetch``
    (Playwright) spawn a headless-Chrome subtree. ``subprocess.run``'s timeout
    path kills only the direct child, so Chrome is reparented to init and leaks
    ~200 MB forever (observed: ~90 orphaned trees, 8.7 GB, OOM-killing the
    worker). Signalling the whole process group reaps the subtree.

    SIGTERM-first gives the tool a chance to close its browser via the DevTools
    protocol (the only way to reap an AppArmor-confined snap Chromium, which the
    unconfined worker cannot signal directly); SIGKILL is the backstop."""
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, OSError):
        pgid = None

    def _sig(signum: int) -> None:
        try:
            if pgid is not None:
                os.killpg(pgid, signum)
            else:  # group lookup failed — fall back to the direct child
                proc.send_signal(signum)
        except (ProcessLookupError, OSError):
            pass

    _sig(signal.SIGTERM)
    try:
        proc.wait(timeout=_GROUP_TERM_GRACE_S)
        return  # exited on SIGTERM — nothing left to kill
    except subprocess.TimeoutExpired:
        pass
    _sig(signal.SIGKILL)

# How much of a tool's stdout to keep for the result normalizer to parse. Tools that emit a
# machine-readable report (e.g. wapiti `-f json`, nuclei/semgrep JSON) write the WHOLE document
# to stdout, often tens-to-hundreds of KB, and a report cut mid-document is invalid — the parser
# then finds no findings at all. So keep enough to hold a full report. This is only the in-memory
# parse buffer; persisted findings are bounded downstream by the per-tool normalizers.
_STDOUT_PARSE_CAP = 5_000_000
_STDERR_CAP = 20_000


def _clip_output(raw: str | None, cap: int) -> tuple[str, bool, int]:
    """Clip output to `cap` chars; return (clipped, was_truncated, full_len) so a truncated
    run is recorded as a coverage note instead of silently losing its tail (#12)."""
    raw = raw or ""
    return raw[:cap], len(raw) > cap, len(raw)


def action_digest(tool_id: str, profile_id: str, target_ref: str, args: dict) -> str:
    blob = json.dumps(
        {"tool": tool_id, "profile": profile_id, "target": target_ref, "args": args},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode()).hexdigest()


def idempotency_key(run_id: str, task_id: str, digest: str) -> str:
    return hashlib.sha256(f"{run_id}:{task_id}:{digest}".encode()).hexdigest()


class ToolBroker:
    def __init__(self, registry: ToolRegistry, vault=None):
        self._registry = registry
        # Optional PrivacyVault: when set, placeholder values in tool args (the model saw
        # tokenized data) are rehydrated to the real values right before argv is built and
        # executed locally. Default None = no change.
        self._vault = vault

    def _rehydrate(self, args: dict) -> dict:
        if self._vault is None:
            return args
        try:
            return self._vault.rehydrate_args(args)
        except Exception:
            return args

    def is_available(self, tool_id: str, args: dict) -> bool:
        """Is this tool's binary resolvable (PATH or an explicit VAPT_*_BIN override)?
        Lets a caller skip forcing a human approval for a tool that would only no-op."""
        try:
            spec = self._registry.get(tool_id)
            argv = spec.build_argv(self._rehydrate(args))
        except Exception:
            return False
        return shutil.which(argv[0]) is not None

    def execute(self, tool_id: str, args: dict) -> ToolResult:
        # Feasibility gate (#13): refuse a command that cannot finish (unbounded brute force)
        # with a remediation, before spending the run's budget on a guaranteed timeout.
        from .feasibility import classify_feasibility
        verdict = classify_feasibility(tool_id, args)
        if not verdict["ok"]:
            now = datetime.now(UTC)
            return ToolResult(
                outcome="failed", exit_code=None, started_at=now, finished_at=now,
                tool_version=None,
                observations=[{"note": f"not run ({verdict['label']}): {verdict['why']}",
                               "remediation": verdict["instead"], "feasibility": "blocked"}],
            )

        spec: ToolSpec = self._registry.get(tool_id)
        argv = spec.build_argv(self._rehydrate(args))  # validates args, raises on option-like
        started = datetime.now(UTC)

        if shutil.which(argv[0]) is None:
            # Tool binary absent in this environment: report unknown, do not fake success.
            finished = datetime.now(UTC)
            return ToolResult(
                outcome="unknown",
                exit_code=None,
                started_at=started,
                finished_at=finished,
                tool_version=spec.version,
                observations=[{"note": f"binary {argv[0]!r} not installed"}],
            )

        # Per-target politeness: give the host a short breather since the previous tool
        # finished, and a longer cooldown if the previous one was heavy (e.g. nikto/nmap_vuln).
        # Fail-open — if Redis is unreachable or no host is derivable this is a no-op.
        throttle.wait_turn(args)

        # Clock the wall-time of just the subprocess so the throttle's "heavy tool" heuristic
        # is based on the tool's own duration, not the pre-run housekeeping.
        proc_started = datetime.now(UTC)
        # Run the tool as the leader of its OWN process group (start_new_session=True)
        # so a timeout can reap the WHOLE subtree, not just the direct child. Without
        # this, a tool that spawns a headless browser (Playwright / chromedp) leaks
        # that browser on timeout — it is reparented to init and never cleaned up.
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # No controlling stdin: a tool that tries to prompt (e.g. a sudo password)
            # gets EOF and fails fast instead of hanging the worker on the terminal.
            stdin=subprocess.DEVNULL,
            text=True,
            shell=False,  # never a shell
            start_new_session=True,
        )
        try:
            try:
                stdout, stderr = proc.communicate(timeout=spec.timeout_s)
            except subprocess.TimeoutExpired:
                # Reap the entire group (browser subtree included), then surface the
                # timeout to the existing handler below.
                _reap_process_group(proc)
                try:
                    proc.communicate(timeout=_GROUP_TERM_GRACE_S)
                except Exception:
                    pass
                raise
            proc = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            finished = datetime.now(UTC)
            clipped, truncated, full_len = _clip_output(proc.stdout, _STDOUT_PARSE_CAP)
            obs = {"stdout": clipped, "stderr": (proc.stderr or "")[:_STDERR_CAP]}
            if truncated:
                # Record the truncation so downstream coverage reporting can flag it instead of
                # treating a cut-short scan as complete.
                obs["stdout_truncated"] = True
                obs["stdout_full_len"] = full_len
            observations = [obs]
            return ToolResult(
                outcome="ok" if proc.returncode in spec.ok_exit_codes else "failed",
                exit_code=proc.returncode,
                started_at=started,
                finished_at=finished,
                tool_version=spec.version,
                observations=observations,
            )
        except subprocess.TimeoutExpired:
            finished = datetime.now(UTC)
            return ToolResult(
                outcome="failed",
                exit_code=None,
                started_at=started,
                finished_at=finished,
                tool_version=spec.version,
                observations=[{"note": "timeout"}],
            )
        finally:
            # Record completion (even for timeout / failure) so a hung tool triggers the
            # heavy-tool cooldown — exactly the DineHub case where arjun kept hanging because
            # the preceding nikto wedged the dev server.
            elapsed = (datetime.now(UTC) - proc_started).total_seconds()
            throttle.record_finish(args, elapsed)
