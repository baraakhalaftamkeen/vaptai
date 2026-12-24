"""Report generation: untrusted tool output is HTML-escaped (no markup injection), the
report is persisted and reflects the findings, and the API exposes get / download /
regenerate / sign-off."""
from __future__ import annotations

import pytest
import vapt_persistence.db as dbmod
from fastapi.testclient import TestClient
from vapt_agents.report import build_and_store, gather, render_html
from vapt_persistence import Base, init_engine
from vapt_persistence.models import (
    Engagement,
    Finding,
    FindingObservation,
    Project,
    Run,
)


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/rep.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="completed"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def test_untrusted_finding_text_is_escaped(db):
    s, run_id = db
    f = Finding(run_id=run_id, title="<script>alert(1)</script> XSS in search",
                status="confirmed", severity="high", description="reflected <b>input</b>")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="nuclei",
                             detail={"file": "<img src=x>", "line": 1}))
    s.commit()

    report = build_and_store(s, run_id, summary="see <b>below</b>", remediation="encode output")
    s.commit()

    assert report.id and report.status == "draft"
    html = report.content
    # The raw script/markup never appears; its escaped form does.
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;alert(1)" in html
    assert "<img src=x>" not in html
    # Counts reflect the finding.
    assert report.stats["counts"]["confirmed"] == 1
    assert report.stats["counts"]["high"] == 1


def test_gather_groups_by_severity(db):
    s, run_id = db
    for sev in ("high", "low", "high"):
        f = Finding(run_id=run_id, title=f"f-{sev}", status="candidate", severity=sev)
        s.add(f)
    s.commit()
    data = gather(s, run_id)
    assert len(data.findings_by_sev["high"]) == 2
    assert len(data.findings_by_sev["low"]) == 1
    assert render_html(data, summary="", remediation="").startswith("<!doctype html>")


# ----------------------------- API flow ----------------------------------- #
@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("VAPT_DATABASE_URL", f"sqlite:///{tmp_path}/api.db")
    monkeypatch.setenv("VAPT_BOOTSTRAP_ADMIN_USER", "admin")
    monkeypatch.setenv("VAPT_BOOTSTRAP_ADMIN_PASSWORD", "pw12345")
    from vapt_api.config import get_settings

    get_settings.cache_clear()
    from vapt_api.main import create_app

    with TestClient(create_app()) as c:
        yield c


def test_report_api_flow(client):
    client.post("/api/v2/auth/session", json={"username": "admin", "password": "pw12345"})
    eng = client.post("/api/v2/engagements", json={
        "name": "Lab", "testing_mode": "black_box", "target_type": "web",
        "scope": {"domains": ["example.com"], "allowed_ports": [80]},
    })
    run = client.post("/api/v2/runs", json={"engagement_id": eng.json()["id"]})
    run_id = run.json()["id"]

    # No report yet.
    assert client.get(f"/api/v2/runs/{run_id}/report").status_code == 404

    # Generate one from current findings (zero is fine), then it is retrievable.
    gen = client.post(f"/api/v2/runs/{run_id}/report/regenerate")
    assert gen.status_code == 200, gen.text
    assert gen.json()["status"] == "draft"

    got = client.get(f"/api/v2/runs/{run_id}/report")
    assert got.status_code == 200 and got.json()["id"] == gen.json()["id"]

    # Download the HTML.
    dl = client.get(f"/api/v2/runs/{run_id}/report/download")
    assert dl.status_code == 200 and dl.headers["content-type"].startswith("text/html")
    assert "<!doctype html>" in dl.text

    # Sign off -> final (admin bypasses the reviewer-role check).
    so = client.post(f"/api/v2/runs/{run_id}/report/signoff")
    assert so.status_code == 200 and so.json()["status"] == "final"
    assert so.json()["signed_off_by"]
    # A second sign-off is a conflict.
    assert client.post(f"/api/v2/runs/{run_id}/report/signoff").status_code == 409


# ----------------------------- readiness gate ----------------------------- #
def test_report_readiness_flags_unvalidated_mediumplus(db):
    from vapt_agents.report import report_readiness
    s, run_id = db
    f = Finding(run_id=run_id, title="SQL injection in search", status="candidate", severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="sqli_detect",
                             detail={"url": "https://x", "status_code": 200}))
    s.commit()
    r = report_readiness(s, run_id)
    assert r["ok"] is False
    assert any("SQL injection in search" in e["title"] for e in r["errors"])
    assert r["errors"][0]["proof_class"] == "unconfirmed"
    assert "down-rate" in r["errors"][0]["fix"]


def test_report_readiness_ok_for_confirmed_and_exploited(db):
    from vapt_agents.report import report_readiness
    s, run_id = db
    f1 = Finding(run_id=run_id, title="Validated IDOR", status="confirmed", severity="high")
    s.add(f1); s.flush()
    s.add(FindingObservation(finding_id=f1.id, source_tool="idor_probe", detail={"url": "https://x"}))
    f2 = Finding(run_id=run_id, title="RCE with shell", status="candidate", severity="critical")
    s.add(f2); s.flush()
    s.add(FindingObservation(finding_id=f2.id, source_tool="impact_probe",
                             detail={"extracted": "uid=0(root)"}))   # execution proof
    s.commit()
    r = report_readiness(s, run_id)
    assert r["ok"] is True and r["errors"] == []


def test_signoff_refused_until_acknowledged(client):
    client.post("/api/v2/auth/session", json={"username": "admin", "password": "pw12345"})
    eng = client.post("/api/v2/engagements", json={
        "name": "Lab", "testing_mode": "black_box", "target_type": "web",
        "scope": {"domains": ["example.com"], "allowed_ports": [80]},
    })
    run = client.post("/api/v2/runs", json={"engagement_id": eng.json()["id"]})
    run_id = run.json()["id"]

    # Insert a high-severity, still-candidate finding with weak evidence.
    s = dbmod.SessionLocal()
    f = Finding(run_id=run_id, title="Reflected XSS in q", status="candidate", severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="dalfox",
                             detail={"url": "https://x", "status_code": 200}))
    s.commit(); s.close()

    assert client.post(f"/api/v2/runs/{run_id}/report/regenerate").status_code == 200

    rd = client.get(f"/api/v2/runs/{run_id}/report/readiness")
    assert rd.status_code == 200 and rd.json()["ok"] is False

    # Plain sign-off is refused with the readiness detail.
    so = client.post(f"/api/v2/runs/{run_id}/report/signoff")
    assert so.status_code == 409
    assert so.json()["detail"]["readiness"]["ok"] is False

    # Explicit acknowledgement lets a reviewer finalize anyway; the override is recorded.
    so2 = client.post(f"/api/v2/runs/{run_id}/report/signoff",
                      json={"acknowledge_unready": True})
    assert so2.status_code == 200 and so2.json()["status"] == "final"
    assert so2.json()["stats"]["signoff_override"]["unvalidated"]


# ----------------------------- cyber score -------------------------------- #
def _cover(s, run_id, *, n_tools: int, n_cmds: int, duration_s: int):
    """Give a run enough execution coverage to reach a given status."""
    from datetime import timedelta
    from vapt_persistence.models import Run, ToolActionRecord
    run = s.get(Run, run_id)
    run.updated_at = run.created_at + timedelta(seconds=duration_s)
    for i in range(n_cmds):
        s.add(ToolActionRecord(
            run_id=run_id, tool_id=f"tool{i % max(n_tools, 1)}", profile_id="p",
            args={}, target_ref="t", action_digest=f"d{i}", idempotency_key=f"{run_id}-k{i}",
            policy_class="p0_passive", state="executed"))
    s.commit()


def test_cyber_score_not_rated_without_execution(db):
    from vapt_agents.report import cyber_score
    s, run_id = db
    f = Finding(run_id=run_id, title="Custom weakness A", status="confirmed", severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail={"url": "x"}))
    s.commit()
    out = cyber_score(s, run_id)
    assert out["status"] == "not_rated" and out["score"] is None


def test_cyber_score_rated_penalizes_by_severity_and_proof(db):
    from vapt_agents.report import cyber_score
    s, run_id = db
    f = Finding(run_id=run_id, title="Custom weakness A", status="confirmed", severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail={"url": "x"}))
    s.commit()
    _cover(s, run_id, n_tools=2, n_cmds=10, duration_s=2000)
    out = cyber_score(s, run_id)
    assert out["status"] == "rated"
    assert out["score"] == 88          # 100 - (15 high * 0.8 confirmed)
    assert out["grade"] == "B"


def test_cyber_score_capped_by_exploited_critical(db):
    from vapt_agents.report import cyber_score
    s, run_id = db
    f = Finding(run_id=run_id, title="Custom RCE", status="candidate", severity="critical")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="impact_probe",
                             detail={"extracted": "uid=0(root)"}))
    s.commit()
    _cover(s, run_id, n_tools=2, n_cmds=10, duration_s=2000)
    out = cyber_score(s, run_id)
    assert out["score"] == 39          # raw 70, capped to 39 by exploited-critical
    assert any("exploited_critical" in c for c in out["caps_applied"])


def test_cyber_score_limited_coverage_is_capped(db):
    from vapt_agents.report import cyber_score
    s, run_id = db
    f = Finding(run_id=run_id, title="Custom weakness A", status="confirmed", severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail={"url": "x"}))
    s.commit()
    _cover(s, run_id, n_tools=1, n_cmds=3, duration_s=120)   # below floors
    out = cyber_score(s, run_id)
    assert out["status"] == "limited"
    assert out["score"] == 69          # raw 88 capped to the limited ceiling
    assert any("limited_coverage" in c for c in out["caps_applied"])
