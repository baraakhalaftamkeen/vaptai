"""Tamper-evident hash chain over the run-event ledger (ledger.verify_chain)."""
from __future__ import annotations

import pytest
from sqlalchemy import update

import vapt_persistence.db as dbmod
from vapt_persistence import Base, init_engine, ledger
from vapt_persistence.models import Engagement, Project, Run, RunEvent


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/chain.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="running"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def _seed(s, run_id):
    ledger.record_event(s, run_id, "phase.intake", {"target": "https://x"})
    ledger.record_event(s, run_id, "tool.run", {"tool": "nmap", "ports": [80, 443]})
    ledger.record_event(s, run_id, "finding.candidate", {"title": "XSS", "sev": "medium"})
    ledger.record_event(s, run_id, "phase.report", {})
    s.commit()


def test_intact_chain_verifies(db):
    s, run_id = db
    _seed(s, run_id)
    out = ledger.verify_chain(s, run_id)
    assert out["ok"] is True
    assert out["count"] == 4 and out["verified"] == 4
    assert out["broken_at"] is None
    # Every event is linked: each prev_hash equals the prior event's entry_hash.
    evs = s.query(RunEvent).filter(RunEvent.run_id == run_id).order_by(RunEvent.seq).all()
    assert evs[0].prev_hash is None
    for a, b in zip(evs, evs[1:]):
        assert b.prev_hash == a.entry_hash


def test_edited_payload_breaks_chain(db):
    s, run_id = db
    _seed(s, run_id)
    # Tamper with a finding's payload directly in the DB, leaving its entry_hash stale.
    s.execute(update(RunEvent)
              .where(RunEvent.run_id == run_id, RunEvent.seq == 3)
              .values(payload={"title": "XSS", "sev": "critical"}))   # sev medium -> critical
    s.commit()
    s.expire_all()
    out = ledger.verify_chain(s, run_id)
    assert out["ok"] is False
    assert out["broken_at"] == 3
    assert "entry_hash" in out["reason"]


def test_deleted_event_breaks_chain(db):
    s, run_id = db
    _seed(s, run_id)
    s.query(RunEvent).filter(RunEvent.run_id == run_id, RunEvent.seq == 2).delete()
    s.commit()
    s.expire_all()
    out = ledger.verify_chain(s, run_id)
    assert out["ok"] is False
    assert out["broken_at"] == 3          # the event that linked to the removed one


def test_legacy_unhashed_events_are_chain_exempt(db):
    s, run_id = db
    # Simulate pre-chain rows (entry_hash NULL), then hashed events after.
    s.add(RunEvent(run_id=run_id, seq=1, kind="run.created", payload={}))
    s.add(RunEvent(run_id=run_id, seq=2, kind="run.started", payload={}))
    s.commit()
    ledger.record_event(s, run_id, "phase.intake", {"target": "x"})
    ledger.record_event(s, run_id, "phase.report", {})
    s.commit()
    out = ledger.verify_chain(s, run_id)
    assert out["ok"] is True
    assert out["count"] == 4
    assert out["verified"] == 2           # only the two hashed events are chained
