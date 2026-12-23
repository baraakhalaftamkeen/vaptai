"""Privacy vault — tokenize sensitive target data before it reaches the model, rehydrate
it only at the local tool-execution boundary (ported from DarkMoon's privacy gateway).

The model reasons over placeholders (``HOST_001``, ``IP_001``, ``CRED_001``) instead of the
client's real hosts, IPs, URLs, emails and credentials, so when an engagement uses a hosted
model the real target data never leaves the perimeter. The mapping is deterministic (same
value → same placeholder) and reversible only inside this process:

  * ``tokenize(text)``            — mask real values before a prompt is sent to the model.
  * ``rehydrate(text)`` /         — restore real values in the tool arguments the model
    ``rehydrate_args(args)``        proposed, at the local exec boundary (argv, no shell).
  * ``retokenize_output(text)``   — re-mask real values that reappear in tool output before
                                     that output is fed back into a prompt.

This is a per-run, in-process vault (simpler than DarkMoon's encrypted-at-rest store; the
values never touch disk). Credentials are registered explicitly (from scope / TestAccount);
hosts/IPs/URLs/emails are auto-detected.
"""
from __future__ import annotations

import re
from collections import defaultdict

_URL_RE = re.compile(r"https?://[^\s'\"<>\\)]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_PLACEHOLDER_RE = re.compile(r"\b(?:URL|EMAIL|IP|HOST|CRED)_\d{3,}\b")

# File extensions a bare "name.ext" domain match is more likely to be — don't tokenize them.
_FILE_EXTS = {"py", "js", "ts", "json", "md", "txt", "html", "htm", "php", "yml", "yaml",
              "xml", "css", "sh", "cfg", "ini", "log", "csv", "sql", "jpg", "png", "svg"}


class PrivacyVault:
    """Deterministic, reversible, in-process tokenizer for one engagement run."""

    def __init__(self) -> None:
        self._to_ph: dict[str, str] = {}
        self._to_real: dict[str, str] = {}
        self._counters: dict[str, int] = defaultdict(int)

    # -- registration -------------------------------------------------------- #
    def _placeholder(self, category: str, value: str) -> str:
        if value in self._to_ph:
            return self._to_ph[value]
        self._counters[category] += 1
        ph = f"{category}_{self._counters[category]:03d}"
        self._to_ph[value] = ph
        self._to_real[ph] = value
        return ph

    def register(self, value: str, category: str = "CRED") -> str:
        """Explicitly vault a value (e.g. a scope credential or self-registered password)."""
        value = (value or "").strip()
        if len(value) < 3:
            return value
        return self._placeholder(category, value)

    # -- tokenize (real -> placeholder) ------------------------------------- #
    def tokenize(self, text: str) -> str:
        if not text or not isinstance(text, str):
            return text
        out = text
        # 1. Known registered reals first (longest first so a value can't be partly matched).
        for real in sorted((r for r in self._to_ph), key=len, reverse=True):
            if real and real in out:
                out = out.replace(real, self._to_ph[real])
        # 2. Auto-detected categories, URL first (its host is consumed with it).
        out = _URL_RE.sub(lambda m: self._placeholder("URL", m.group(0)), out)
        out = _EMAIL_RE.sub(lambda m: self._placeholder("EMAIL", m.group(0)), out)
        out = _IPV4_RE.sub(lambda m: self._placeholder("IP", m.group(0)), out)

        def _dom(m: re.Match) -> str:
            val = m.group(0)
            if val.rsplit(".", 1)[-1].lower() in _FILE_EXTS:
                return val                       # looks like a filename, not a host
            return self._placeholder("HOST", val)

        out = _DOMAIN_RE.sub(_dom, out)
        return out

    def tokenize_messages(self, messages: list[dict]) -> list[dict]:
        """Return a copy of chat messages with every content string tokenized."""
        return [{**m, "content": self.tokenize(m.get("content", ""))} for m in messages]

    # -- rehydrate (placeholder -> real) ------------------------------------ #
    def rehydrate(self, text: str) -> str:
        if not text or not isinstance(text, str):
            return text
        return _PLACEHOLDER_RE.sub(lambda m: self._to_real.get(m.group(0), m.group(0)), text)

    def rehydrate_args(self, args):
        """Recursively rehydrate placeholders in a tool-args structure (dict/list/str)."""
        if isinstance(args, str):
            return self.rehydrate(args)
        if isinstance(args, dict):
            return {k: self.rehydrate_args(v) for k, v in args.items()}
        if isinstance(args, list):
            return [self.rehydrate_args(v) for v in args]
        return args

    # -- output re-masking --------------------------------------------------- #
    def retokenize_output(self, text: str) -> str:
        """Strip ANSI (so colour codes can't glue to a value and defeat \\b), then tokenize
        so real values that surface in tool output are masked before re-entering a prompt."""
        if not text or not isinstance(text, str):
            return text
        return self.tokenize(_ANSI_RE.sub("", text))

    def contains_placeholder(self, text: str) -> bool:
        return bool(text) and isinstance(text, str) and bool(_PLACEHOLDER_RE.search(text))

    @property
    def size(self) -> int:
        return len(self._to_ph)
