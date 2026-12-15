"""WAF-detection safety net (phases.ensure_waf_signal).

Run 4fbdac9f missed Cloudflare on jawibly because all three persisted WAF signals were
absent (the intake node never ran, wafw00f found nothing, nuclei didn't fire) and nothing
did a live check. This net does one live header probe in the scan node and records the
`intake.waf_detected` event so evasion / the origin pivot / rate limiting all agree.
"""
from __future__ import annotations

import vapt_persistence.db as dbmod
import pytest
import requests
from vapt_agents import phases
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Project, Run, RunEvent
from sqlalchemy import func, select


class _FakeResp:
    def __init__(self, headers):
        from requests.structures import CaseInsensitiveDict
        self.headers = CaseInsensitiveDict(headers)   # real responses are case-insensitive


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/waf.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="L", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t-waf", status="running"); s.add(r); s.flush()
    s.commit()
    phases._WAF_DETECTED_CACHE.clear()
    yield s, r.id
    s.close()


def test_live_probe_detects_cloudflare(monkeypatch):
    monkeypatch.setattr(requests, "get",
                        lambda *a, **k: _FakeResp({"Server": "cloudflare", "CF-RAY": "abc"}))
    assert phases._live_waf_probe("x.test") == (True, "Cloudflare")


def test_live_probe_no_waf(monkeypatch):
    monkeypatch.setattr(requests, "get", lambda *a, **k: _FakeResp({"Server": "nginx"}))
    assert phases._live_waf_probe("x.test") == (False, "")


def test_ensure_records_signal_and_is_idempotent(db, monkeypatch):
    s, run_id = db
    monkeypatch.setattr(requests, "get",
                        lambda *a, **k: _FakeResp({"Server": "cloudflare"}))
    assert phases.ensure_waf_signal(s, run_id, "x.test") is True   # NEWLY recorded
    assert phases._waf_detected(s, run_id) is True                 # downstream now agrees
    n = s.execute(select(func.count()).select_from(RunEvent)
                  .where(RunEvent.run_id == run_id,
                         RunEvent.kind == "intake.waf_detected")).scalar()
    assert n == 1
    # second call no-ops: a signal already exists, so it returns False (not "newly recorded")
    # and emits nothing further — exactly one event, no spam on repeated scan-node entries.
    phases._WAF_DETECTED_CACHE.clear()
    assert phases.ensure_waf_signal(s, run_id, "x.test") is False
    n2 = s.execute(select(func.count()).select_from(RunEvent)
                   .where(RunEvent.run_id == run_id,
                          RunEvent.kind == "intake.waf_detected")).scalar()
    assert n2 == 1


def test_ensure_no_waf_records_nothing(db, monkeypatch):
    s, run_id = db
    monkeypatch.setattr(requests, "get", lambda *a, **k: _FakeResp({"Server": "nginx"}))
    assert phases.ensure_waf_signal(s, run_id, "x.test") is False
    n = s.execute(select(func.count()).select_from(RunEvent)
                  .where(RunEvent.run_id == run_id,
                         RunEvent.kind == "intake.waf_detected")).scalar()
    assert n == 0
