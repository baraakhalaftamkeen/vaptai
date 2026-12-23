"""Traffic capture store: verbatim req/resp evidence that promotes proof + attack-path edges."""
from __future__ import annotations

import pytest

import vapt_persistence.db as dbmod
from vapt_agents import attack_path as ap
from vapt_agents import enrichment as en
from vapt_agents import traffic as tf
from vapt_persistence import Base, init_engine, ledger
from vapt_persistence.models import Engagement, Finding, Project, Run


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/traffic.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="running"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def test_capture_detail_has_proof_keys():
    d = tf.capture_detail(method="GET", url="https://x/a", status_code=200,
                          request_text="GET /a", response_text="HTTP/1.1 200 OK\n\nsecret=abc")
    assert d["request"] and d["response"] and d["method"] == "GET"


def test_attached_capture_counts_as_confirmed_proof(db):
    s, run_id = db
    f = Finding(run_id=run_id, title="SQLi in id", status="candidate", severity="high")
    s.add(f); s.flush()
    tf.attach_capture(s, f.id, tf.capture_detail(
        method="GET", url="https://x?id=1", status_code=200,
        request_text="GET /?id=1", response_text="HTTP/1.1 200\n\nok"))
    s.commit()
    # classify_proof reads the request+response pair as CONFIRMED (not a bare lead).
    pairs = [("capture", o.detail) for o in f.observations]
    assert en.classify_proof(pairs, "candidate")[0] == "confirmed"


def test_record_capture_is_tamper_evident(db):
    s, run_id = db
    tf.record_capture(s, run_id, method="GET", url="https://x", status_code=200,
                      response_text="body")
    tf.record_capture(s, run_id, method="POST", url="https://x/login", status_code=302)
    s.commit()
    log = tf.traffic_log(s, run_id)
    assert len(log) == 2 and log[0]["method"] == "GET" and log[1]["url"].endswith("/login")
    # The capture log lives on the hash-chained ledger.
    assert ledger.verify_chain(s, run_id)["ok"] is True


def test_capture_value_promotes_attack_path_edge(db):
    s, run_id = db
    from datetime import UTC, datetime, timedelta
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    key = "SESS_SIGNKEY_9f8e7d"
    # A confirmed LFI whose captured response leaked a signing key (grants read_file).
    a = Finding(run_id=run_id, title="LFI reads config", status="confirmed", severity="high")
    s.add(a); s.flush(); a.created_at = t0
    tf.attach_capture(s, a.id, tf.capture_detail(
        method="GET", url="https://x/../config", status_code=200,
        request_text="GET /../config", response_text=f"HTTP/1.1 200\n\nsecret={key}",
        extracted=key))
    # A later confirmed finding (grants know_signing_key) whose evidence shows that same key.
    b = Finding(run_id=run_id, title="Exposed JWT signing key", status="confirmed", severity="high")
    s.add(b); s.flush(); b.created_at = t0 + timedelta(seconds=30)
    tf.attach_capture(s, b.id, tf.capture_detail(
        method="GET", url="https://x/debug", status_code=200,
        request_text="GET /debug", response_text=f"loaded key {key}"))
    s.commit()
    edges = ap.build_edges(s, run_id)
    e = next(x for x in edges if x["to_cap"] == "know_signing_key")
    assert e["verdict"] == "evidence_backed"      # captured value links producer→consumer
