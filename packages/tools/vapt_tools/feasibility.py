"""Can't-finish command classifier (ported from DarkMoon's execution guard).

Before a tool runs, catch proposals that cannot complete in a useful time — an unbounded
brute force against a giant wordlist is the classic one — and refuse them WITH a remediation
(what to do instead), rather than burning the run's budget on a command that will time out.

Deterministic and conservative: it only blocks clearly-doomed cases, so a legitimate bounded
run is never refused. Most of our tools are argv-built with typed, bounded args and never trip
this; it is a safety net for brute-force-style tools and obviously-unbounded arguments.
"""
from __future__ import annotations

import json
import re

# Tools whose whole job is guessing — doomed without a bound.
_BRUTE_TOOLS = frozenset({
    "hydra", "medusa", "ncrack", "patator", "crackmapexec_brute", "nxc_brute",
})

# Argument shapes that signal an enormous candidate space.
_HUGE_SPACE_RE = re.compile(
    r"rockyou"
    r"|/usr/share/wordlists/"
    r"|seclists/.*(?:big|huge|all[-_ ]?the|10[-_ ]?million)"
    r"|\b\d{7,}\b",                      # a 7+ digit count (≥10M candidates)
    re.IGNORECASE,
)

# Keys that, when set to a positive number, mean the attacker bounded the attempt space.
_BOUND_KEYS = ("max_attempts", "max", "limit", "attempts", "wordlist_size", "n", "count")


def _is_bounded(args: dict) -> bool:
    for k in _BOUND_KEYS:
        v = args.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)) and v > 0:
            return True
        if isinstance(v, str) and v.strip().isdigit() and int(v) > 0:
            return True
    return False


def classify_feasibility(tool_id: str, args: dict | None) -> dict:
    """Return {ok, label, why, instead}. ok=False means 'do not run — it won't finish'."""
    args = args or {}
    blob = json.dumps(args, default=str).lower()
    if tool_id in _BRUTE_TOOLS and _HUGE_SPACE_RE.search(blob) and not _is_bounded(args):
        return {
            "ok": False,
            "label": "wont_finish",
            "why": (f"{tool_id} against a very large candidate space with no attempt bound "
                    "will not finish in a useful time"),
            "instead": ("use a small targeted credential list, add a max-attempts/rate bound, "
                        "or run known/default-credential checks first"),
        }
    return {"ok": True, "label": "ok", "why": "", "instead": ""}
