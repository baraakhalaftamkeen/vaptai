"""Learnings loop: patterns confirmed across multiple runs become candidate skills."""
from __future__ import annotations

import pytest

import vapt_persistence.db as dbmod
from vapt_agents import learnings as le
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Finding, FindingObservation, Project, Run


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/learn.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r1 = Run(engagement_id=e.id, thread_id="t1", status="completed"); s.add(r1)
    r2 = Run(engagement_id=e.id, thread_id="t2", status="completed"); s.add(r2)
    s.flush(); s.commit()
    yield s, e.id, r1.id, r2.id
    s.close()


def _confirm(s, run_id, cls, sev="high"):
    f = Finding(run_id=run_id, title=f"{cls} finding", status="confirmed", severity=sev)
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail={"class": cls}))
    s.commit()
    return f.id


def test_pattern_in_two_runs_is_a_candidate(db):
    s, eng_id, r1, r2 = db
    _confirm(s, r1, "custom_weakness_x")
    _confirm(s, r2, "custom_weakness_x")      # same class, a DIFFERENT run
    _confirm(s, r1, "xss")                      # only one run → not yet a learning
    cands = le.derive_candidates(s, engagement_id=eng_id, min_confirmations=2)
    by_type = {c["finding_type"]: c for c in cands}
    assert "custom_weakness_x" in by_type
    assert "xss" not in by_type                 # single-run pattern excluded
    c = by_type["custom_weakness_x"]
    assert c["confirmations"] == 2
    assert c["covered_by_skill"] is None        # genuinely new knowledge
    assert c["proposed_skill_id"] == "learned-custom-weakness-x"


def test_repeated_in_same_run_is_not_two_confirmations(db):
    s, eng_id, r1, _r2 = db
    _confirm(s, r1, "custom_weakness_x")
    _confirm(s, r1, "custom_weakness_x")       # same run twice → still ONE confirmation
    cands = le.derive_candidates(s, engagement_id=eng_id, min_confirmations=2)
    assert all(c["finding_type"] != "custom_weakness_x" for c in cands)


def test_known_class_is_flagged_as_covered(db):
    s, eng_id, r1, r2 = db
    _confirm(s, r1, "idor")
    _confirm(s, r2, "idor")
    cands = le.derive_candidates(s, engagement_id=eng_id, min_confirmations=2)
    idor = next(c for c in cands if c["finding_type"] == "idor")
    assert idor["covered_by_skill"]            # an IDOR skill already exists


def test_skill_stub_renders_review_ready():
    stub = le.skill_stub_for({
        "finding_type": "custom_weakness_x", "title": "Custom Weakness X",
        "top_severity": "high", "confirmations": 2,
        "proposed_skill_id": "learned-custom-weakness-x",
    })
    assert "id: learned-custom-weakness-x" in stub
    assert "phase: scan" in stub
    assert "## Pass/Fail" in stub and "## Expected Evidence" in stub
