"""The run-drive advisory lock — one driver per run WITHOUT locking the run row.

Replaces the whole-run `SELECT ... FOR UPDATE` on the run row (which wedged a run whenever a
worker died/hung uncleanly: the lingering row lock made the watchdog's skip_locked claim skip
it forever). The advisory lock gives the same mutual exclusion but leaves the run row always
readable/updatable. On SQLite (dev/tests) GET_LOCK does not exist, so it is a no-op acquire.
"""
from __future__ import annotations

import vapt_persistence.db as dbmod
import pytest
from vapt_orch import tasks
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Project, Run


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/lock.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="L", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t-lk", status="queued"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def test_sqlite_lock_is_noop_acquire(db):
    _s, run_id = db
    # No GET_LOCK on sqlite → always acquires; re-entrant/sequential acquire is fine.
    with tasks._run_drive_lock(run_id) as a:
        assert a is True
    with tasks._run_drive_lock(run_id) as b:
        assert b is True


def test_lock_run_is_a_plain_read_no_for_update(db):
    s, run_id = db
    run = tasks._lock_run(s, run_id)         # must NOT row-lock (plain read)
    assert run is not None and run.id == run_id
    # A second session can read the same run concurrently (would block under FOR UPDATE).
    s2 = dbmod.SessionLocal()
    try:
        assert tasks._lock_run(s2, run_id).id == run_id
    finally:
        s2.close()


def test_start_run_locked_missing_run(db):
    _s, _run_id = db                         # fixture points the engine at a real schema
    assert tasks._start_run_locked("does-not-exist")["status"] == "missing"


def test_resume_run_locked_missing_run(db):
    _s, _run_id = db
    assert tasks._resume_run_locked("does-not-exist", "approve", "")["status"] == "missing"
