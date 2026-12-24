"""Attack-path edges + deterministic (no-model) promotion to evidence-backed."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

import vapt_persistence.db as dbmod
from vapt_agents import attack_path as ap
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Finding, FindingObservation, Project, Run

_T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/ap.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="running"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def _add(s, run_id, title, detail, *, status="confirmed", when=None):
    f = Finding(run_id=run_id, title=title, status=status, severity="high")
    s.add(f); s.flush()
    if when is not None:
        f.created_at = when
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail=detail))
    s.commit()
    return f.id


_KEY = "KEYMAT_abcdef123456"


def test_edge_evidence_backed_on_shared_value_and_ordering(db):
    s, run_id = db
    _add(s, run_id, "LFI reads app config", {"class": "lfi", "extracted": _KEY}, when=_T0)
    _add(s, run_id, "Exposed JWT signing key",
         {"evidence": f"recovered {_KEY} from /config"}, when=_T0 + timedelta(seconds=10))
    edges = ap.build_edges(s, run_id)
    e = next(x for x in edges if x["from_cap"] == "read_file" and x["to_cap"] == "know_signing_key")
    assert e["verdict"] == "evidence_backed"
    assert "observed_flow" in e["reason"]


def test_edge_possible_without_shared_value(db):
    s, run_id = db
    _add(s, run_id, "LFI reads app config", {"class": "lfi", "extracted": _KEY}, when=_T0)
    _add(s, run_id, "Exposed JWT signing key",
         {"evidence": "a different unrelated key"}, when=_T0 + timedelta(seconds=10))
    e = next(x for x in ap.build_edges(s, run_id) if x["to_cap"] == "know_signing_key")
    assert e["verdict"] == "possible" and e["reason"] == "no_shared_value"


def test_edge_possible_when_consumer_precedes_producer(db):
    s, run_id = db
    # The signing-key finding is recorded BEFORE the LFI that supposedly produced the value.
    _add(s, run_id, "LFI reads app config", {"class": "lfi", "extracted": _KEY},
         when=_T0 + timedelta(seconds=10))
    _add(s, run_id, "Exposed JWT signing key",
         {"evidence": f"recovered {_KEY}"}, when=_T0)
    e = next(x for x in ap.build_edges(s, run_id) if x["to_cap"] == "know_signing_key")
    assert e["verdict"] == "possible" and e["reason"] == "consumer_precedes_producer"


def test_unproven_findings_make_no_edges(db):
    s, run_id = db
    _add(s, run_id, "LFI reads app config", {"class": "lfi", "extracted": _KEY},
         status="candidate", when=_T0)
    _add(s, run_id, "Exposed JWT signing key", {"evidence": _KEY},
         status="candidate", when=_T0 + timedelta(seconds=10))
    assert ap.build_edges(s, run_id) == []


def test_path_labelled_by_weakest_edge(db):
    s, run_id = db
    _add(s, run_id, "LFI reads app config", {"class": "lfi", "extracted": _KEY}, when=_T0)
    _add(s, run_id, "Exposed JWT signing key",
         {"evidence": f"recovered {_KEY}"}, when=_T0 + timedelta(seconds=10))
    _add(s, run_id, "Admin account takeover", {"class": "privilege_escalation"},
         when=_T0 + timedelta(seconds=20))
    paths = ap.build_paths(s, run_id)
    assert paths, "expected a multi-step path"
    longest = max(paths, key=lambda p: p["length"])
    assert longest["length"] == 2                 # LFI -> signing key -> admin
    assert longest["verdict"] == "possible"       # the key->admin hop has no shared value
