#!/usr/bin/env python3
"""eval_score.py — precision/recall scoring for VAPT-AI benchmark runs.

The existing harnesses (run_vulhub.sh, eval_xbow.py) answer "did we find the known
vuln?" — that is RECALL only. This scorer adds the other half: it classifies every
reported finding against a ground-truth label (benchmarks/targets.yaml) into
TP / FP / FN and reports precision, recall and F1 — overall and PER PROBE
(source_tool) — including false positives measured on clean/negative targets.

It is a thin API client (like eval_xbow.py): it reads findings from the running API
by run_id, so score a run AFTER the engagement has completed.

Usage
-----
  # score one run against one labelled target
  scripts/eval_score.py --run <run_id> --target flask_ssti

  # score a batch: a JSON map {target_id: run_id}
  scripts/eval_score.py --run-map runs.json

  # also count 'candidate' (not just 'confirmed') findings
  scripts/eval_score.py --run-map runs.json --include-candidates

  # only count findings at/above a severity when scoring precision on negatives
  scripts/eval_score.py --run-map runs.json --min-severity medium

Environment (same as eval_xbow.py)
  VAPT_API_URL          API base (default http://localhost:8000)
  VAPT_SESSION_COOKIE   vapt_session cookie value, OR
  VAPT_ADMIN_USER / VAPT_ADMIN_PASSWORD   admin creds for auto-login

Scoring definitions (documented so the numbers are defensible)
  A labelled `expected` entry E matches a finding F when E.type (with '_' and ' '
  treated as equivalent) is a case-insensitive substring of F's title, and — if
  E.endpoint is given — E.endpoint is a substring of F's URL.
    • TP  = expected entries matched by ≥1 counted finding            (recall numerator)
    • FN  = expected entries with no matching counted finding
    • true_findings  = counted findings matching ≥1 expected entry
    • false_findings = counted findings matching NO expected entry, on targets that
      are exhaustive (all negatives, and positives flagged exhaustive: true)
    • unexpected     = the same non-matching findings on NON-exhaustive targets —
      reported but NOT charged as FP (a real app may have extra real bugs)
  precision = true_findings / (true_findings + false_findings)
  recall    = TP / (TP + FN)
  Per-probe precision attributes each counted finding's true/false verdict to its
  observation source_tool.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

try:
    import requests
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except ImportError:
    print("eval_score.py needs `requests`", file=sys.stderr)
    raise SystemExit(2)

try:
    import yaml
except ImportError:
    print("eval_score.py needs PyYAML (`pip install pyyaml`)", file=sys.stderr)
    raise SystemExit(2)

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class APIClient:
    """Minimal authenticated client, mirroring scripts/eval_xbow.py."""

    def __init__(self, base_url: str) -> None:
        self.base = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.verify = False
        self._auth()

    def _auth(self) -> None:
        cookie = os.environ.get("VAPT_SESSION_COOKIE", "").strip()
        if cookie:
            self.session.cookies.set("vapt_session", cookie)
            try:
                if self.session.get(f"{self.base}/api/v2/auth/me", timeout=5).ok:
                    return
            except Exception:
                pass
        user = os.environ.get("VAPT_ADMIN_USER", "admin")
        pw = os.environ.get("VAPT_ADMIN_PASSWORD", "").strip()
        if pw:
            try:
                r = self.session.post(f"{self.base}/api/v2/auth/session",
                                      json={"username": user, "password": pw}, timeout=10)
                if not r.ok:
                    print(f"  WARN: login failed ({r.status_code})", file=sys.stderr)
            except Exception as e:
                print(f"  WARN: login error: {e}", file=sys.stderr)

    def findings(self, run_id: str) -> list[dict]:
        r = self.session.get(f"{self.base}/api/v2/runs/{run_id}/findings", timeout=30)
        r.raise_for_status()
        return r.json() or []


def _norm(s: str) -> str:
    return (s or "").lower().replace("_", " ").strip()


def _source_tool(finding: dict) -> str:
    obs = finding.get("observations") or []
    for o in obs:
        st = (o or {}).get("source_tool")
        if st:
            return st
    return "unknown"


def _matches(exp: dict, finding: dict) -> bool:
    """Does an expected label match this finding (by title substring + optional endpoint)?"""
    want = _norm(str(exp.get("type", "")))
    if not want:
        return False
    hay = _norm(finding.get("title", ""))
    # try both spellings of the slug so 'path_traversal' matches 'path traversal'
    if want not in hay and want.replace(" ", "") not in hay.replace(" ", ""):
        return False
    ep = exp.get("endpoint")
    if ep and ep not in (finding.get("target_url") or ""):
        return False
    return True


def score_target(tgt: dict, findings: list[dict], *, include_candidates: bool,
                 min_sev: int) -> dict:
    expected = tgt.get("expected") or []
    exhaustive = bool(tgt.get("exhaustive")) or not expected  # negatives are exhaustive

    counted = []
    for f in findings:
        status = str(f.get("status", "")).lower()
        if status == "confirmed" or (include_candidates and status == "candidate"):
            if _SEV_RANK.get(str(f.get("severity", "info")).lower(), 0) >= min_sev:
                counted.append(f)

    matched_expected = set()
    true_findings: list[dict] = []
    nonmatching: list[dict] = []
    for f in counted:
        hit = False
        for i, exp in enumerate(expected):
            if _matches(exp, f):
                matched_expected.add(i)
                hit = True
        (true_findings if hit else nonmatching).append(f)

    false_findings = nonmatching if exhaustive else []
    unexpected = [] if exhaustive else nonmatching

    # per-probe tallies: {tool: [true, false]}
    per_probe: dict[str, list[int]] = {}
    for f in true_findings:
        per_probe.setdefault(_source_tool(f), [0, 0])[0] += 1
    for f in false_findings:
        per_probe.setdefault(_source_tool(f), [0, 0])[1] += 1

    return {
        "id": tgt.get("id", "?"),
        "negative": not expected,
        "exhaustive": exhaustive,
        "expected_total": len(expected),
        "tp_labels": len(matched_expected),
        "fn_labels": len(expected) - len(matched_expected),
        "true_findings": len(true_findings),
        "false_findings": len(false_findings),
        "unexpected": len(unexpected),
        "per_probe": per_probe,
        "fp_samples": [f.get("title", "")[:90] for f in false_findings[:5]],
        "fn_samples": [expected[i] for i in range(len(expected)) if i not in matched_expected],
    }


def _ratio(num: int, den: int) -> str:
    return f"{(num / den * 100):5.1f}%" if den else "   n/a"


def main() -> int:
    ap = argparse.ArgumentParser(description="Precision/recall scorer for VAPT-AI benchmarks")
    ap.add_argument("--targets", default="benchmarks/targets.yaml")
    ap.add_argument("--run", help="a run_id (with --target)")
    ap.add_argument("--target", help="target id in the label file (with --run)")
    ap.add_argument("--run-map", help="JSON file: {target_id: run_id, ...}")
    ap.add_argument("--include-candidates", action="store_true",
                    help="also count status=candidate findings (default: confirmed only)")
    ap.add_argument("--min-severity", default="info", choices=list(_SEV_RANK))
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = ap.parse_args()

    with open(args.targets) as fh:
        labels = {t["id"]: t for t in (yaml.safe_load(fh) or {}).get("targets", [])}

    run_map: dict[str, str] = {}
    if args.run_map:
        with open(args.run_map) as fh:
            run_map = json.load(fh)
    elif args.run and args.target:
        run_map = {args.target: args.run}
    else:
        ap.error("provide either --run-map, or both --run and --target")

    api = APIClient(os.environ.get("VAPT_API_URL", "http://localhost:8000"))
    min_sev = _SEV_RANK[args.min_severity]

    rows = []
    for tid, rid in run_map.items():
        if tid not in labels:
            print(f"  WARN: no label for target '{tid}' — skipping", file=sys.stderr)
            continue
        try:
            fs = api.findings(rid)
        except Exception as e:
            print(f"  WARN: could not fetch findings for {tid}/{rid}: {e}", file=sys.stderr)
            continue
        rows.append(score_target(labels[tid], fs,
                                 include_candidates=args.include_candidates, min_sev=min_sev))

    # Aggregate
    agg_true = sum(r["true_findings"] for r in rows)
    agg_false = sum(r["false_findings"] for r in rows)
    agg_tp = sum(r["tp_labels"] for r in rows)
    agg_fn = sum(r["fn_labels"] for r in rows)
    precision = agg_true / (agg_true + agg_false) if (agg_true + agg_false) else None
    recall = agg_tp / (agg_tp + agg_fn) if (agg_tp + agg_fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)

    probe: dict[str, list[int]] = {}
    for r in rows:
        for tool, (t, f) in r["per_probe"].items():
            probe.setdefault(tool, [0, 0])
            probe[tool][0] += t
            probe[tool][1] += f

    if args.json:
        print(json.dumps({"targets": rows,
                          "precision": precision, "recall": recall, "f1": f1,
                          "true_findings": agg_true, "false_findings": agg_false,
                          "tp_labels": agg_tp, "fn_labels": agg_fn,
                          "per_probe": probe}, indent=2))
        return 0

    print("\n=== Per target ===")
    print(f"{'target':32} {'kind':4} {'recall(lbl)':>12} {'FP(find)':>9}  notes")
    for r in rows:
        kind = "NEG" if r["negative"] else "POS"
        rec = _ratio(r["tp_labels"], r["expected_total"]) if r["expected_total"] else "   —"
        note = ""
        if r["fn_samples"]:
            note += f"missed={[e.get('type') for e in r['fn_samples']]} "
        if r["false_findings"]:
            note += f"FP={r['fp_samples']}"
        elif r["unexpected"]:
            note += f"unexpected={r['unexpected']} (not charged)"
        print(f"{r['id']:32} {kind:4} {rec:>12} {r['false_findings']:>9}  {note}")

    print("\n=== Per probe (precision) ===")
    print(f"{'source_tool':28} {'true':>5} {'false':>6} {'precision':>10}")
    for tool, (t, f) in sorted(probe.items(), key=lambda kv: -(kv[1][1])):
        print(f"{tool:28} {t:>5} {f:>6} {_ratio(t, t + f):>10}")

    print("\n=== Overall ===")
    print(f"  precision = {_ratio(agg_true, agg_true + agg_false)}  "
          f"(true={agg_true}, false={agg_false})")
    print(f"  recall    = {_ratio(agg_tp, agg_tp + agg_fn)}  "
          f"(found={agg_tp}, missed={agg_fn})")
    print(f"  F1        = {f'{f1*100:5.1f}%' if f1 is not None else '   n/a'}")
    print("\nNote: false positives are measured on exhaustive/negative targets; extra "
          "findings on non-exhaustive positives are shown as 'unexpected', not FP.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
