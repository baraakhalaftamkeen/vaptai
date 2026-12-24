#!/usr/bin/env python3
"""eval_juiceshop.py — OWASP Juice Shop benchmark for VAPT-AI v2.

Why a dedicated runner (vs eval_run.py + eval_score.py)
-------------------------------------------------------
eval_score.py grades Juice Shop by matching our *finding titles* against the
``expected`` labels in benchmarks/targets.yaml — useful, but it measures how we
*report*, not whether we actually *exploited* anything. Juice Shop ships its own
authoritative, server-verified ground truth: the **scoreboard**. The app flips a
challenge to ``solved: true`` only when the real exploit condition is observed on
the server — independent of how (or whether) we title a finding.

This runner uses that scoreboard as the primary metric:

  1. snapshot ``GET /api/Challenges`` (the solved-set) BEFORE the run,
  2. drive a VAPT-AI engagement + auto-approve run against the app,
  3. snapshot the scoreboard AFTER, and
  4. score the DELTA = challenges this run actually solved, broken down by
     category and difficulty (plus a difficulty-weighted "stars" score).

It also records our findings and writes a run-map so eval_score.py can add the
finding-level precision/recall view (--score). The two numbers answer different
questions and belong side by side: scoreboard = exploitation recall (objective);
eval_score = reporting precision/recall (did we say the right things, cleanly).

Usage (from repo root, services running)
----------------------------------------
    export VAPT_ADMIN_PASSWORD=...        # or VAPT_SESSION_COOKIE=...

    # deploy Juice Shop (if not already up), run, grade by scoreboard:
    python scripts/eval_juiceshop.py --deploy

    # use an instance you already have on :3001, keep it running after:
    python scripts/eval_juiceshop.py --keep

    # also run the finding-level precision/recall scorer afterwards:
    python scripts/eval_juiceshop.py --deploy --score

    # just check scoreboard plumbing without scanning:
    python scripts/eval_juiceshop.py --deploy --dry-run

Environment
    VAPT_API_URL          API base (default http://localhost:8000)
    VAPT_SESSION_COOKIE   vapt_session cookie value, OR
    VAPT_ADMIN_USER / VAPT_ADMIN_PASSWORD   admin creds for auto-login
    JUICE_IMAGE           Juice Shop image (default bkimminich/juice-shop)
    JUICE_PORT            host port (default 3001)
    JUICE_TIMEOUT         per-run timeout in seconds (default 1800)
    JUICE_RESULTS_DIR     output dir (default ./juiceshop-eval-results)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except ImportError:
    print("eval_juiceshop.py needs `requests`", file=sys.stderr)
    raise SystemExit(2)

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent

API_URL = os.environ.get("VAPT_API_URL", "http://localhost:8000")
IMAGE = os.environ.get("JUICE_IMAGE", "bkimminich/juice-shop")
PORT = int(os.environ.get("JUICE_PORT", "3001"))
CONTAINER_PORT = 3000
TIMEOUT_S = int(os.environ.get("JUICE_TIMEOUT", "1800"))
RESULTS_DIR = Path(os.environ.get("JUICE_RESULTS_DIR", "./juiceshop-eval-results"))
CONTAINER_NAME = "eval_juice_shop"
POLL_INTERVAL = 10


# ---------------------------------------------------------------------------
# VAPT-AI API client (mirrors scripts/eval_run.py / eval_score.py)
# ---------------------------------------------------------------------------
class APIClient:
    def __init__(self, base_url: str) -> None:
        self.base = base_url.rstrip("/")
        self.s = requests.Session()
        self.s.verify = False
        self.authed = False

    def authenticate(self) -> bool:
        cookie = os.environ.get("VAPT_SESSION_COOKIE", "").strip()
        if cookie:
            self.s.cookies.set("vapt_session", cookie)
            try:
                if self.s.get(f"{self.base}/api/v2/auth/me", timeout=5).ok:
                    self.authed = True
                    return True
            except Exception:
                pass
        pw = os.environ.get("VAPT_ADMIN_PASSWORD", "").strip()
        if pw:
            user = os.environ.get("VAPT_ADMIN_USER", "admin")
            try:
                r = self.s.post(f"{self.base}/api/v2/auth/session",
                                json={"username": user, "password": pw}, timeout=10)
                if r.ok:
                    self.authed = True
                    return True
                print(f"  login failed ({r.status_code}): {r.text[:120]}", file=sys.stderr)
            except Exception as e:
                print(f"  login error: {e}", file=sys.stderr)
        print("  ERROR: no auth — set VAPT_SESSION_COOKIE or VAPT_ADMIN_PASSWORD",
              file=sys.stderr)
        return False

    def post(self, path: str, body: dict) -> dict:
        r = self.s.post(f"{self.base}{path}", json=body, timeout=15)
        r.raise_for_status()
        return r.json()

    def get(self, path: str) -> dict:
        r = self.s.get(f"{self.base}{path}", timeout=30)
        r.raise_for_status()
        return r.json()


# ---------------------------------------------------------------------------
# Juice Shop deploy + scoreboard
# ---------------------------------------------------------------------------
def reachable(url: str, timeout: float = 6.0) -> bool:
    try:
        return requests.get(url, timeout=timeout, verify=False,
                            allow_redirects=True).status_code < 600
    except Exception:
        return False


def deploy(url: str, *, force: bool = False) -> bool:
    """`docker run` Juice Shop. Returns True once reachable.

    Idempotent by default (an already-reachable port is reused). With force=True
    (the --fresh path) it always starts a new container; if the port is still held
    after removing ours, something foreign owns it and the run would be scored
    against a baseline we don't control — so fail loudly instead."""
    if reachable(url) and not force:
        print(f"  already reachable at {url}")
        return True
    subprocess.run(["docker", "rm", "-f", CONTAINER_NAME],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if force and reachable(url):
        print(f"  ERROR: :{PORT} is still serving after removing '{CONTAINER_NAME}' — "
              f"another process/container owns it. Free the port or drop --fresh.",
              file=sys.stderr)
        return False
    print(f"  docker run {IMAGE} on :{PORT} -> {CONTAINER_PORT} …")
    rc = subprocess.run(
        ["docker", "run", "-d", "--name", CONTAINER_NAME,
         "-p", f"{PORT}:{CONTAINER_PORT}", IMAGE],
        stdout=subprocess.DEVNULL).returncode
    if rc != 0:
        print(f"  ERROR: docker run failed (rc={rc})", file=sys.stderr)
        return False
    # Juice Shop (Node) takes a few seconds to boot.
    for _ in range(45):
        if reachable(url):
            return True
        time.sleep(2)
    return reachable(url)


def teardown() -> None:
    subprocess.run(["docker", "rm", "-f", CONTAINER_NAME],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fetch_scoreboard(base_url: str) -> list[dict]:
    """Return the Juice Shop challenge list: [{key,name,category,difficulty,solved}].

    The app exposes it unauthenticated at /api/Challenges (Sequelize REST). Shapes
    seen across versions: {"data":[...]} (current) and a bare list (older). Robust
    to both, and to a lowercase route."""
    for path in ("/api/Challenges/", "/api/Challenges", "/api/challenges"):
        try:
            r = requests.get(base_url.rstrip("/") + path, timeout=15, verify=False)
            if not r.ok:
                continue
            body = r.json()
            rows = body.get("data") if isinstance(body, dict) else body
            if isinstance(rows, list) and rows:
                return rows
        except Exception:
            continue
    return []


def solved_keys(rows: list[dict]) -> set[str]:
    out = set()
    for c in rows:
        if c.get("solved"):
            out.add(c.get("key") or c.get("name") or str(c.get("id")))
    return out


def _stars(c: dict) -> int:
    try:
        return int(c.get("difficulty") or 0)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Engagement lifecycle (same scope conventions as eval_run.py)
# ---------------------------------------------------------------------------
def engagement_body(url: str) -> dict:
    return {
        "name": "eval: juice_shop",
        "testing_mode": os.environ.get("JUICE_TESTING_MODE", "black_box"),
        "target_type": "web",
        "target_description": f"OWASP Juice Shop benchmark on {url}",
        "scope": {
            "domains": ["localhost", "127.0.0.1"],
            "ip_cidrs": ["127.0.0.1/32"],
            "url_paths": [url],
            "exclusions": [],
            "allowed_ports": str(PORT),
            "allowed_action_classes": ["p0_passive", "p1_low_impact", "p2_intrusive"],
            "allow_exploitation": True,
            "poc_playbook": "http_evidence",
            "data_sensitivity": "standard",
        },
    }


def poll(api: APIClient, run_id: str, timeout_s: int) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            data = api.get(f"/api/v2/runs/{run_id}")
            st = data.get("status", "unknown")
            if st in ("completed", "failed", "cancelled"):
                return st
            print(f"    ... {st}/{data.get('phase','?')} "
                  f"({int(deadline - time.time())}s left)")
        except Exception:
            pass
        time.sleep(POLL_INTERVAL)
    return "timeout"


def get_findings(api: APIClient, run_id: str) -> list[dict]:
    try:
        return api.get(f"/api/v2/runs/{run_id}/findings") or []
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Grading + reporting
# ---------------------------------------------------------------------------
def grade(before: list[dict], after: list[dict], findings: list[dict]) -> dict:
    by_key = {(c.get("key") or c.get("name") or str(c.get("id"))): c for c in after}
    base = solved_keys(before)
    final = solved_keys(after)
    newly = sorted(final - base)
    total = len(after)

    by_cat: dict[str, dict[str, int]] = {}
    by_diff: dict[int, dict[str, int]] = {}
    weighted_solved = weighted_max = 0
    for c in after:
        key = c.get("key") or c.get("name") or str(c.get("id"))
        cat = c.get("category") or "?"
        d = _stars(c)
        by_cat.setdefault(cat, {"solved": 0, "total": 0})["total"] += 1
        by_diff.setdefault(d, {"solved": 0, "total": 0})["total"] += 1
        weighted_max += d
        if key in final:
            by_cat[cat]["solved"] += 1
            by_diff[d]["solved"] += 1
            weighted_solved += d

    confirmed = sum(1 for f in findings if str(f.get("status")) == "confirmed")
    return {
        "total_challenges": total,
        "baseline_solved": len(base),
        "newly_solved_count": len(newly),
        "newly_solved": [
            {
                "key": k,
                "name": by_key.get(k, {}).get("name", k),
                "category": by_key.get(k, {}).get("category", "?"),
                "difficulty": _stars(by_key.get(k, {})),
            }
            for k in newly
        ],
        "solved_by_category": by_cat,
        "solved_by_difficulty": {str(k): v for k, v in sorted(by_diff.items())},
        "weighted_score": weighted_solved,
        "weighted_max": weighted_max,
        "findings_count": len(findings),
        "confirmed_count": confirmed,
    }


def print_report(g: dict) -> None:
    print("\n" + "=" * 70)
    print("OWASP JUICE SHOP — SCOREBOARD RESULT")
    print("=" * 70)
    total = g["total_challenges"] or 1
    solved = g["newly_solved_count"]
    print(f"  Challenges solved : {solved}/{g['total_challenges']} "
          f"({solved / total * 100:.1f}%)")
    print(f"  Difficulty score  : {g['weighted_score']}/{g['weighted_max']} stars")
    print(f"  Findings reported : {g['confirmed_count']} confirmed "
          f"/ {g['findings_count']} total")
    if g["baseline_solved"]:
        print(f"  (baseline already-solved, excluded: {g['baseline_solved']})")

    print("\n  By category:")
    for cat, v in sorted(g["solved_by_category"].items(),
                         key=lambda kv: -kv[1]["solved"]):
        if v["solved"]:
            print(f"    {cat:32} {v['solved']:>2}/{v['total']}")

    print("\n  By difficulty (stars):")
    for d, v in g["solved_by_difficulty"].items():
        if v["solved"]:
            print(f"    {'*' * int(d):6} {v['solved']:>2}/{v['total']}")

    if g["newly_solved"]:
        print("\n  Solved challenges:")
        for c in g["newly_solved"]:
            print(f"    [{c['difficulty']}*] {c['category']:22} {c['name']}")


def save(g: dict, meta: dict) -> Path:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = {**meta, **g, "timestamp": datetime.now(timezone.utc).isoformat()}
    path = RESULTS_DIR / "juice_shop.json"
    path.write_text(json.dumps(out, indent=2))
    return path


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="OWASP Juice Shop benchmark for VAPT-AI")
    ap.add_argument("--deploy", action="store_true",
                    help="docker-run Juice Shop if it isn't already reachable")
    ap.add_argument("--fresh", action="store_true",
                    help="force a brand-new container (baseline 0 solved) even if one "
                         "is already running — the reproducible way to benchmark")
    ap.add_argument("--keep", action="store_true",
                    help="don't tear down the container afterwards")
    ap.add_argument("--no-deploy", action="store_true",
                    help="require an already-running instance (never docker-run)")
    ap.add_argument("--dry-run", action="store_true",
                    help="deploy + verify scoreboard plumbing, then stop (no scan)")
    ap.add_argument("--timeout", type=int, default=TIMEOUT_S)
    ap.add_argument("--score", action="store_true",
                    help="after the run, invoke eval_score.py for finding precision/recall")
    args = ap.parse_args()

    url = f"http://localhost:{PORT}"
    we_deployed = False
    t0 = time.time()

    # 1. Ensure the app is up.
    if args.fresh:
        if args.no_deploy:
            print("ERROR: --fresh and --no-deploy are mutually exclusive", file=sys.stderr)
            return 1
        print("  --fresh: replacing any existing container for a clean baseline …")
        teardown()
        if not deploy(url, force=True):
            print(f"ERROR: could not deploy a fresh Juice Shop on {url}", file=sys.stderr)
            return 1
        we_deployed = True
    elif args.no_deploy or not args.deploy:
        if not reachable(url):
            print(f"ERROR: Juice Shop not reachable at {url} "
                  f"(pass --deploy to docker-run it).", file=sys.stderr)
            return 1
    else:
        if not reachable(url):
            if not deploy(url):
                print(f"ERROR: could not deploy Juice Shop on {url}", file=sys.stderr)
                return 1
            we_deployed = True
    print(f"Juice Shop reachable at {url}")

    # 2. Baseline scoreboard (fresh container => all unsolved).
    before = fetch_scoreboard(url)
    if not before:
        print(f"ERROR: could not read scoreboard at {url}/api/Challenges "
              f"— is this really Juice Shop?", file=sys.stderr)
        if we_deployed and not args.keep:
            teardown()
        return 1
    print(f"Scoreboard: {len(before)} challenges, "
          f"{len(solved_keys(before))} already solved")

    if args.dry_run:
        print("DRY RUN — scoreboard plumbing OK; skipping scan.")
        if we_deployed and not args.keep:
            teardown()
        return 0

    # 3. Authenticate + drive the engagement.
    api = APIClient(API_URL)
    if not api.authenticate():
        if we_deployed and not args.keep:
            teardown()
        return 1
    print(f"Authenticated to {API_URL}")

    error = ""
    run_id = eng_id = ""
    run_status = "unknown"
    try:
        eng = api.post("/api/v2/engagements", engagement_body(url))
        eng_id = eng["id"]
        run = api.post("/api/v2/runs", {"engagement_id": eng_id, "auto_approve": True})
        run_id = run["id"]
        print(f"engagement={eng_id}  run={run_id} — waiting (<={args.timeout}s) …")
        run_status = poll(api, run_id, args.timeout)
        print(f"run status: {run_status}")
    except Exception as e:
        error = str(e)
        print(f"ERROR driving run: {e}", file=sys.stderr)

    # 4. Final scoreboard + findings, then grade on the delta.
    after = fetch_scoreboard(url) or before
    findings = get_findings(api, run_id) if run_id else []
    g = grade(before, after, findings)

    grade_label = ("ERROR" if error else
                   "TIMEOUT" if run_status == "timeout" else
                   "SOLVED" if g["newly_solved_count"] else "NONE")
    meta = {
        "target_id": "juice_shop",
        "host_url": url,
        "image": IMAGE,
        "engagement_id": eng_id,
        "run_id": run_id,
        "run_status": run_status,
        "grade": grade_label,
        "error": error,
        "elapsed_s": round(time.time() - t0, 1),
    }
    print_report(g)
    path = save(g, meta)

    if findings:
        (RESULTS_DIR / "findings.json").write_text(json.dumps(findings, indent=2))
    # Run-map for eval_score.py (finding-level precision/recall view).
    if run_id:
        run_map = RESULTS_DIR / "run-map.json"
        run_map.write_text(json.dumps({"juice_shop": run_id}, indent=2))
        print(f"\nResults: {path}\nRun-map: {run_map}")

    # 5. Optional finding-level scoring.
    if args.score and run_id:
        print("\n--- eval_score.py (finding precision/recall) ---")
        subprocess.run(
            [sys.executable, str(_HERE / "eval_score.py"),
             "--run", run_id, "--target", "juice_shop", "--include-candidates"],
            cwd=str(_ROOT))

    # 6. Teardown only what we started.
    if we_deployed and not args.keep:
        print("\nTearing down Juice Shop container …")
        teardown()
    elif reachable(url):
        print(f"\n(leaving Juice Shop running at {url})")

    return 0 if grade_label not in ("ERROR",) else 1


if __name__ == "__main__":
    raise SystemExit(main())
