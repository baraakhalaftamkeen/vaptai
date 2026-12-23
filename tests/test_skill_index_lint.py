"""Skill index (names-only menu for the prompt) + structural lint (CI gate)."""
from __future__ import annotations

from pathlib import Path

from vapt_skills import SKILL_REGISTRY, SkillRegistry, lint_skills, skill_index


def test_shipped_library_lints_clean():
    """Every shipped SKILL must be a real runbook, not a stub — a CI gate."""
    issues = lint_skills(SKILL_REGISTRY)
    assert issues == [], f"shipped skills failed lint: {issues}"


def test_skill_index_lists_names_and_filters_by_phase():
    idx = skill_index("scan")
    assert "Skills available for the scan phase" in idx
    # Lists skill ids as a menu.
    assert "- [scan-" in idx
    # Phase filter excludes other phases.
    assert "recon-" not in idx
    # The unfiltered index covers more phases.
    full = skill_index()
    assert "recon-" in full and "scan-" in full


def _write(p: Path, rel: str, text: str):
    f = p / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text, encoding="utf-8")


def test_lint_flags_stub_skill(tmp_path):
    _write(tmp_path, "scan/good.md",
           "---\nid: good-skill\ntitle: Good\nphase: scan\n"
           "when_to_use: Use when testing for a clear reflected XSS on a rendered sink.\n"
           "tools_available: [http_probe]\n---\n"
           "## Steps\n1. Do the thing.\n2. Observe the rendered sink for execution.\n")
    _write(tmp_path, "scan/bad.md",
           "---\nid: bad-stub\ntitle: Bad\nphase: scan\n"
           "when_to_use: short\ntools_available: [http_probe]\n---\ntiny\n")
    reg = SkillRegistry.load(tmp_path)
    issues = {(i["skill"], i["issue"]) for i in lint_skills(reg)}
    bad = {iss for (sk, iss) in issues if sk == "bad-stub"}
    assert any("when_to_use" in i for i in bad)
    assert any("body" in i for i in bad)
    # The good skill is clean.
    assert not any(sk == "good-skill" for (sk, _iss) in issues)
