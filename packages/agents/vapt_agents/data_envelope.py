"""DataEnvelope — nonce-tagged boundary for target-derived content.

Wraps untrusted content (tool output, target responses, crawled pages) in a
tagged boundary before it reaches the LLM planner, so the model can distinguish
operator instructions from target data. This mitigates prompt injection from
target-controlled content that might attempt to redirect the planner.

Adapted from ARTEX's ARTEX_DATA boundary pattern.
"""
from __future__ import annotations

import secrets

BOUNDARY_TAG = "VAPT_DATA"


def _nonce() -> str:
    return secrets.token_hex(8)


def wrap(content: str, label: str = "target_output") -> str:
    """Wrap target-derived content in a nonce-tagged boundary.

    >>> wrapped = wrap("HTTP/1.1 200 OK\\nServer: Apache", "http_response")
    >>> "VAPT_DATA" in wrapped
    True
    """
    n = _nonce()
    return (
        f"<{BOUNDARY_TAG} nonce={n} label={label}>\n"
        f"{content}\n"
        f"</{BOUNDARY_TAG} nonce={n}>"
    )


def wrap_evidence(evidence: str, tool_id: str = "") -> str:
    """Wrap tool evidence for safe inclusion in planner prompts."""
    label = f"evidence:{tool_id}" if tool_id else "evidence"
    return wrap(evidence, label=label)


def wrap_facts(facts_text: str) -> str:
    """Wrap the exploration graph overview for planner prompts."""
    return wrap(facts_text, label="exploration_graph")


def strip(content: str) -> str:
    """Remove all VAPT_DATA envelope boundaries from content.

    Used when the content needs to be processed as plain text (e.g., for
    display in the UI or storage in findings)."""
    import re
    pattern = rf"</?{BOUNDARY_TAG}\s+nonce=[a-f0-9]+(?:\s+label=\S+)?>"
    return re.sub(pattern, "", content).strip()
