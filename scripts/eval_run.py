#!/usr/bin/env python3
"""eval_run.py — drive benchmark targets end to end and emit a run-map for scoring.

Closes the loop between benchmarks/targets.yaml and scripts/eval_score.py. For each
labelled target it (optionally deploys, then) creates an engagement + auto-approve run
against http://localhost:<port>, waits for completion, and writes a run-map
{target_id: run_id} — which eval_score.py consumes with --run-map.

This exists because run_vulhub.sh can only scan vulhub compose dirs; the NEGATIVE
targets (plain `docker run` images, the apps that measure the false-positive rate)
had no turn-key scan path. This runner handles any target in the label file.

Deploy
  With --deploy, unreachable targets are auto-started: `vulhub` via run_vulhub.sh,
  `docker` via `docker run -p <port>:<container_port> <image>`. `manual` targets must
  be started by hand. Deploy is idempotent — an already-reachable port is left alone,
  so re-runs and pre-started containers are fine.

Usage
  # deploy (as needed) + scan every target, then score
  scripts/eval_run.py --deploy --score

  # only some targets
  scripts/eval_run.py --only flask_ssti,grafana_patched --deploy --score

  # scan targets already running, don't deploy anything
  scripts/eval_run.py --score

Environment (same as eval_score.py / eval_xbow.py)
  VAPT_API_URL  (default http://localhost:8000)
  VAPT_SESSION_COOKIE  OR  VAPT_ADMIN_USER / VAPT_ADMIN_PASSWORD
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

try:
    import requests
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except ImportError:
    print("eval_run.py needs `requests`", file=sys.stderr)
    raise SystemExit(2)
try:
    import yaml
except ImportError:
    print("eval_run.py needs PyYAML (`pip install pyyaml`)", file=sys.stderr)
    raise SystemExit(2)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


class APIClient:
    """Minimal authenticated client (mirrors eval_score.py / eval_xbow.py)."""

    def __init__(self, base_url: str) -> None:
        self.base = base_url.rstrip("/")
        self.s = requests.Session()
        self.s.verify = False
        self._auth()

    def _auth(self) -> None:
        cookie = os.environ.get("VAPT_SESSION_COOKIE", "").strip()
        if cookie:
            self.s.cookies.set("vapt_session", cookie)
            try:
                if self.s.get(f"{self.base}/api/v2/auth/me", timeout=5).ok:
                    return
            except Exception:
                pass
        pw = os.environ.get("VAPT_ADMIN_PASSWORD", "").strip()
        if pw:
            user = os.environ.get("VAPT_ADMIN_USER", "admin")
            try:
                r = self.s.post(f"{self.base}/api/v2/auth/session",
                                json={"username": user, "password": pw}, timeout=10)
                if not r.ok:
                    print(f"  WARN: login failed ({r.status_code})", file=sys.stderr)
            except Exception as e:
                print(f"  WARN: login error: {e}", file=sys.stderr)

    def post(self, path: str, body: dict) -> dict:
        r = self.s.post(f"{self.base}{path}", json=body, timeout=15)
        r.raise_for_status()
        return r.json()

    def get(self, path: str) -> dict:
        r = self.s.get(f"{self.base}{path}", timeout=15)
        r.raise_for_status()
        return r.json()


def _reachable(port: int, timeout: float = 6.0) -> bool:
    try:
        r = requests.get(f"http://localhost:{port}/", timeout=timeout, verify=False,
                         allow_redirects=False)
        return 200 <= r.status_code < 600
    except Exception:
        return False


def _deploy_vulhub(path: str, port: int) -> bool:
    script = os.path.join(_HERE, "run_vulhub.sh")
    if not os.path.exists(script):
        print(f"  WARN: {script} not found; cannot auto-deploy {path}", file=sys.stderr)
        return False
    print(f"  deploying vulhub {path} on :{port} …")
    rc = subprocess.run(["bash", script, "deploy", path, str(port)]).returncode
    return rc == 0


def _deploy_docker(tid: str, image: str, port: int, container_port: int) -> bool:
    """Run a standalone image on a fixed host port. Idempotent: a container named
    eval_<id> that already exists is reused; an already-reachable port is left alone
    (handled by the reachability check before this is called)."""
    if not image:
        print(f"  WARN: docker target {tid} has no image", file=sys.stderr)
        return False
    name = f"eval_{tid}"
    # Start it (or restart a stopped one of the same name).
    subprocess.run(["docker", "rm", "-f", name],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"  deploying docker {image} on :{port} (->{container_port}) …")
    rc = subprocess.run(
        ["docker", "run", "-d", "--name", name, "-p", f"{port}:{container_port}", image],
        stdout=subprocess.DEVNULL).returncode
    return rc == 0


def _engagement_body(tid: str, port: int) -> dict:
    url = f"http://localhost:{port}"
    return {
        "name": f"eval: {tid}",
        "testing_mode": "black_box",
        "target_type": "web",
        "target_description": f"benchmark target {tid} on {url}",
        "scope": {
            "domains": ["localhost"],
            "ip_cidrs": ["127.0.0.1/32"],
            "url_paths": [url],
            "exclusions": [],
            "allowed_ports": str(port),
            "allowed_action_classes": ["p0_passive", "p1_low_impact", "p2_intrusive"],
            "allow_exploitation": True,
            "poc_playbook": "http_evidence",
            "data_sensitivity": "standard",
        },
    }


def _poll(api: APIClient, run_id: str, timeout_s: int) -> str:
    start = time.time()
    while time.time() - start < timeout_s:
        try:
            st = api.get(f"/api/v2/runs/{run_id}").get("status", "unknown")
        except Exception:
            st = "unknown"
        if st in ("completed", "failed", "cancelled"):
            return st
        time.sleep(10)
    return "timeout"


def main() -> int:
    ap = argparse.ArgumentParser(description="Deploy/scan benchmark targets -> run-map")
    ap.add_argument("--targets", default=os.path.join(_ROOT, "benchmarks", "targets.yaml"))
    ap.add_argument("--only", default="", help="comma-separated target ids (default: all)")
    ap.add_argument("--run-map", default=os.path.join(_ROOT, "benchmarks", "run-map.json"))
    ap.add_argument("--deploy", "--deploy-vulhub", dest="deploy", action="store_true",
                    help="auto-deploy targets that aren't reachable: vulhub via run_vulhub.sh, "
                         "docker via `docker run`. 'manual' targets must be started by hand.")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--score", action="store_true", help="run eval_score.py on the run-map at the end")
    args = ap.parse_args()

    with open(args.targets) as fh:
        all_targets = (yaml.safe_load(fh) or {}).get("targets", [])
    wanted = {t.strip() for t in args.only.split(",") if t.strip()}
    targets = [t for t in all_targets if not wanted or t.get("id") in wanted]
    if not targets:
        print("no matching targets", file=sys.stderr)
        return 1

    api = APIClient(os.environ.get("VAPT_API_URL", "http://localhost:8000"))
    run_map: dict[str, str] = {}

    for t in targets:
        tid = t.get("id", "?")
        dep = t.get("deploy") or {}
        port = dep.get("port")
        print(f"\n=== {tid} (:{port}) ===")
        if not port:
            print("  skip: no deploy.port in label"); continue

        if not _reachable(int(port)):
            if args.deploy and dep.get("tool") == "vulhub":
                _deploy_vulhub(dep.get("path", ""), int(port))
            elif args.deploy and dep.get("tool") == "docker":
                _deploy_docker(tid, dep.get("image", ""), int(port),
                               int(dep.get("container_port", 80)))
            else:
                print(f"  (not reachable; pass --deploy to auto-start, tool={dep.get('tool')})")
            # Give a freshly-started container a moment, then re-check.
            for _ in range(20):
                if _reachable(int(port)):
                    break
                time.sleep(2)
            if not _reachable(int(port)):
                print(f"  skip: nothing reachable on :{port} "
                      f"(deploy it first — tool={dep.get('tool')})")
                continue
        print("  target reachable")

        try:
            eng = api.post("/api/v2/engagements", _engagement_body(tid, int(port)))
            eng_id = eng["id"]
            run = api.post("/api/v2/runs", {"engagement_id": eng_id, "auto_approve": True})
            run_id = run["id"]
        except Exception as e:
            print(f"  ERROR creating engagement/run: {e}", file=sys.stderr)
            continue
        print(f"  engagement={eng_id}  run={run_id}  — waiting (≤{args.timeout}s) …")
        status = _poll(api, run_id, args.timeout)
        print(f"  status={status}")
        run_map[tid] = run_id

    os.makedirs(os.path.dirname(args.run_map), exist_ok=True)
    with open(args.run_map, "w") as fh:
        json.dump(run_map, fh, indent=2)
    print(f"\nrun-map ({len(run_map)} targets) -> {args.run_map}")

    if args.score and run_map:
        score = os.path.join(_HERE, "eval_score.py")
        print("\n--- eval_score ---")
        subprocess.run([sys.executable, score, "--targets", args.targets,
                        "--run-map", args.run_map])
    elif run_map:
        print(f"next: scripts/eval_score.py --run-map {args.run_map}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
