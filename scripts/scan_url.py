#!/usr/bin/env python3
"""scan_url.py — create + dispatch a web scan against any URL from the CLI.

Mirrors what the web UI does: log in as the bootstrap admin, create an
engagement scoped to the URL, then POST an auto-approve run (which fires the
orchestrator via the outbox, same as a UI-started scan).

Usage:
  python scripts/scan_url.py http://localhost:8888
  python scripts/scan_url.py http://localhost:8888 --mode gray_box \
      --web-user me@test.local --web-pass 'Passw0rd!'

Auth + API base come from .env (VAPT_BOOTSTRAP_ADMIN_USER/PASSWORD, and the API
on :8000) or the matching env vars; override with --api / --user / --password.
"""
from __future__ import annotations

import argparse
import os
import sys
from urllib.parse import urlparse

try:
    import requests
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except ImportError:
    sys.exit("scan_url.py needs `requests` (activate the project venv)")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_env() -> None:
    path = os.path.join(_ROOT, ".env")
    if not os.path.exists(path):
        return
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main() -> int:
    _load_env()
    ap = argparse.ArgumentParser(description="Create + dispatch a web scan against a URL")
    ap.add_argument("url", help="target URL, e.g. http://localhost:8888")
    ap.add_argument("--api", default=os.environ.get("VAPT_API_BASE", "http://localhost:8000"))
    ap.add_argument("--user", default=os.environ.get("VAPT_BOOTSTRAP_ADMIN_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("VAPT_BOOTSTRAP_ADMIN_PASSWORD", ""))
    ap.add_argument("--name", default="")
    ap.add_argument("--mode", choices=("black_box", "gray_box", "white_box"),
                    default="black_box",
                    help="black_box self-registers; gray_box uses --web-user/--web-pass")
    ap.add_argument("--web-user", default="")
    ap.add_argument("--web-pass", default="")
    args = ap.parse_args()

    p = urlparse(args.url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return _fail(f"bad url: {args.url!r}")
    host = p.hostname
    port = str(p.port or (443 if p.scheme == "https" else 80))
    base_url = f"{p.scheme}://{p.netloc}"
    name = args.name or f"scan: {host}:{port}"

    s = requests.Session()
    s.verify = False
    api = args.api.rstrip("/")

    # 1. Log in (bootstrap admin) -> session cookie.
    if not args.password:
        return _fail("no admin password (set VAPT_BOOTSTRAP_ADMIN_PASSWORD or pass --password)")
    r = s.post(f"{api}/api/v2/auth/session",
               json={"username": args.user, "password": args.password}, timeout=15)
    if not r.ok:
        return _fail(f"login failed ({r.status_code}): {r.text[:200]}")

    # 2. Create the engagement scoped to this URL.
    eng_body = {
        "name": name,
        "testing_mode": args.mode,
        "target_type": "web",
        "target_description": f"CLI scan of {base_url}",
        "scope": {
            "domains": [host],
            "ip_cidrs": [],
            "url_paths": [base_url],
            "exclusions": [],
            "allowed_ports": port,
            "allowed_action_classes": ["p0_passive", "p1_low_impact", "p2_intrusive"],
            "allow_exploitation": True,
            "poc_playbook": "http_evidence",
            "data_sensitivity": "standard",
        },
    }
    r = s.post(f"{api}/api/v2/engagements", json=eng_body, timeout=15)
    if not r.ok:
        return _fail(f"engagement create failed ({r.status_code}): {r.text[:300]}")
    eng_id = r.json()["id"]

    # 3. Create an auto-approve run (fires the orchestrator).
    run_body: dict = {"engagement_id": eng_id, "auto_approve": True}
    if args.web_user:
        run_body["web_username"] = args.web_user
        run_body["web_password"] = args.web_pass
    r = s.post(f"{api}/api/v2/runs", json=run_body, timeout=20)
    if not r.ok:
        return _fail(f"run create failed ({r.status_code}): {r.text[:300]}")
    run = r.json()
    run_id = run.get("id", "?")

    print(f"engagement: {eng_id}")
    print(f"run:        {run_id}   status={run.get('status')}")
    print(f"target:     {base_url}  mode={args.mode}")
    print(f"watch:      {api.replace(':8000', ':3000')}/runs/{run_id}")
    return 0


def _fail(msg: str) -> int:
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
