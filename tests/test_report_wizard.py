"""Report wizard + clean-finding-title support:

* the catalog now gives human titles (no tool prefix / snake_case) for the webvuln types,
* deterministic enrichment puts the CVE id in the title and an NVD reference,
* gather() honours the wizard's per-finding selection and severity filter,
* the API exposes build-from-selection, batch enrich, and manual title/description edits.
"""
from __future__ import annotations

import pytest
import vapt_persistence.db as dbmod
from fastapi.testclient import TestClient
from vapt_agents import finding_catalog as fc
from vapt_agents.enrichment import deterministic_enrichment
from vapt_agents.report import gather
from vapt_persistence import Base, init_engine
from vapt_persistence.models import (
    Engagement,
    Finding,
    FindingObservation,
    Project,
    Run,
)


@pytest.mark.parametrize("raw_title, detail, expect_contains, not_contains", [
    ("rest_bola_probe: bola_collection at http://x/api/Users", {"class": "bola_collection"},
     "authorization", "rest_bola_probe"),
    ("mass_assign_probe: mass_assignment at http://x", {"class": "mass_assignment"},
     "Mass assignment", "mass_assign_probe"),
    ("auth_bypass_probe: auth_bypass at http://x", {"class": "auth_bypass"},
     "Authentication bypass", "_"),
    ("jwt_forge_probe: jwt_signature_not_verified at http://x", {"class": "jwt_signature_not_verified"},
     "JWT signature not verified", "jwt_forge_probe"),
    ("sensitive_file_probe: sensitive_file_exposure at http://x", {"class": "sensitive_file_exposure"},
     "Sensitive file exposed", "sensitive_file_probe"),
])
def test_catalog_gives_clean_titles(raw_title, detail, expect_contains, not_contains):
    ftype, entry = fc.lookup(raw_title, detail)
    title = fc.human_title(ftype, raw_title)
    assert entry is not None, f"no catalog entry for {ftype}"
    assert expect_contains.lower() in title.lower()
    assert not_contains not in title  # no tool prefix / leftover underscore


def test_catalog_title_parses_from_title_without_detail():
    # Even with no observation detail, the tool-prefixed title must resolve cleanly.
    ftype, entry = fc.lookup("rest_bola_probe: bola_write at http://x/api/BasketItems/1", None)
    assert ftype == "bola_write"
    assert "rest_bola_probe" not in fc.human_title(ftype, "")


class _Obs:
    def __init__(self, tool, detail):
        self.source_tool = tool
        self.detail = detail


def test_deterministic_enrichment_cve_title_and_reference():
    enr, sev, _ = deterministic_enrichment(
        "nuclei: Grafana path traversal", "high", "",
        [_Obs("nuclei", {"cve": "CVE-2021-43798", "url": "http://x"})])
    assert "CVE-2021-43798" in enr["human_title"]
    assert any("nvd.nist.gov" in r and "CVE-2021-43798" in r for r in enr["references"])
    assert enr["cve_id"] == "CVE-2021-43798"


def test_non_cve_enrichment_has_empty_cve_fields():
    enr, _, _ = deterministic_enrichment(
        "rest_bola_probe: bola_collection at http://x", "high", "",
        [_Obs("rest_bola_probe", {"class": "bola_collection"})])
    assert enr["cve_id"] == ""
    assert enr["references"] == []
    assert "broken object-level" in enr["human_title"].lower()


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/wiz.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="completed"); s.add(r); s.flush()
    ids = {}
    for sev in ("critical", "high", "low"):
        f = Finding(run_id=r.id, title=f"f-{sev}", status="confirmed", severity=sev)
        s.add(f); s.flush()
        ids[sev] = f.id
    s.commit()
    yield s, r.id, ids
    s.close()


def test_gather_include_ids_filters(db):
    s, run_id, ids = db
    data = gather(s, run_id, include_ids={ids["critical"]})
    assert data.counts["total"] == 1
    assert len(data.findings_by_sev["critical"]) == 1
    assert len(data.findings_by_sev["high"]) == 0


def test_gather_severities_filter(db):
    s, run_id, _ = db
    data = gather(s, run_id, severities={"critical", "high"})
    assert data.counts["total"] == 2
    assert len(data.findings_by_sev["low"]) == 0


def _add(s, run_id, *, title, severity, detail=None, status="confirmed", resolution="open"):
    f = Finding(run_id=run_id, title=title, status=status, severity=severity,
                resolution_status=resolution)
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe", detail=detail or {}))
    s.commit()
    return f.id


def test_report_applies_catalog_severity_floor(db):
    # Stored as 'high', but mass assignment to a privileged field is catalog-critical.
    s, run_id, _ = db
    _add(s, run_id, title="mass_assign_probe: mass_assignment at http://x", severity="high",
         detail={"class": "mass_assignment", "param": "role"})
    data = gather(s, run_id)
    titles = [f["title"] for f in data.findings_by_sev["critical"]]
    assert any("mass assignment" in t.lower() for t in titles), "floor should promote to critical"


def test_report_excludes_info_noise(db):
    s, run_id, _ = db
    _add(s, run_id, title="Owasp Juice Shop Detected — localhost:3001/", severity="info")
    _add(s, run_id, title="web_param_probe: no vuln signature matched", severity="info")
    data = gather(s, run_id)
    assert data.counts["info"] == 0
    assert all(f["severity"] != "info" for v in data.findings_by_sev.values() for f in v)


def test_report_excludes_false_positives(db):
    s, run_id, _ = db
    fp_id = _add(s, run_id, title="SSRF (localhost) confirmed", severity="high",
                 detail={"class": "ssrf_localhost"}, resolution="false_positive")
    data = gather(s, run_id)
    all_titles = [f["raw_title"] for v in data.findings_by_sev.values() for f in v]
    assert "SSRF (localhost) confirmed" not in all_titles


def test_report_uses_catalog_cwe_not_tool_refs(db):
    s, run_id, _ = db
    _add(s, run_id, title="auth_bypass_probe: auth_bypass at http://x/login", severity="critical",
         detail={"class": "auth_bypass"})
    data = gather(s, run_id)
    f = next(f for v in data.findings_by_sev.values() for f in v if f.get("ftype") == "auth_bypass")
    assert "CWE-287" in f["framework_refs"]["cwe"]
    assert "CWE-203" not in f["framework_refs"]["cwe"]


def test_report_groups_identical_types_into_one_block(db):
    from vapt_agents.report import _group_findings
    s, run_id, _ = db
    for i in (1, 2, 3):
        _add(s, run_id, title=f"rest_bola_probe: bola_object at http://x/api/Users/{i}",
             severity="high", detail={"class": "bola_object", "url": f"http://x/api/Users/{i}"})
    data = gather(s, run_id)
    flat = [f for v in data.findings_by_sev.values() for f in v if f.get("ftype") == "bola_object"]
    groups = _group_findings(flat)
    assert len(groups) == 1 and len(groups[0]["members"]) == 3


def test_cvss_cell_real_or_dash():
    from vapt_agents.report import _cvss_cell
    assert _cvss_cell(7.5) == "7.5"
    assert _cvss_cell(None) == "—"
    assert _cvss_cell("bad") == "—"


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


def _seed_run_with_findings(client):
    client.post("/api/v2/auth/session", json={"username": "admin", "password": "pw12345"})
    eng = client.post("/api/v2/engagements", json={
        "name": "Lab", "testing_mode": "black_box", "target_type": "web",
        "scope": {"domains": ["example.com"], "allowed_ports": [80]},
    }).json()
    run_id = client.post("/api/v2/runs", json={"engagement_id": eng["id"]}).json()["id"]
    # Insert findings directly via the DB session the app uses.
    import vapt_persistence.db as _db
    from vapt_persistence.models import Finding
    s = _db.SessionLocal()
    ids = {}
    for sev in ("critical", "high"):
        f = Finding(run_id=run_id, title=f"rest_bola_probe: bola_collection ({sev})",
                    status="confirmed", severity=sev)
        s.add(f); s.flush(); ids[sev] = f.id
    s.commit(); s.close()
    return run_id, ids


def test_build_from_selection_api(client):
    run_id, ids = _seed_run_with_findings(client)
    # Build a report that includes only the critical finding.
    r = client.post(f"/api/v2/runs/{run_id}/report/build",
                    json={"include_finding_ids": [ids["critical"]]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "draft"
    assert r.json()["stats"]["counts"]["total"] == 1


def test_manual_edit_and_batch_enrich_api(client):
    run_id, ids = _seed_run_with_findings(client)
    # Manual title/description edit persists into enrichment and wins.
    up = client.patch(f"/api/v2/findings/{ids['critical']}",
                      json={"human_title": "Any user can read every account",
                            "description": "Custom analyst wording."})
    assert up.status_code == 200, up.text
    assert up.json()["enrichment"]["human_title"] == "Any user can read every account"
    assert up.json()["enrichment"]["edited"] is True

    # Batch enrich (offline → deterministic catalog) gives clean titles for all.
    be = client.post(f"/api/v2/runs/{run_id}/findings/enrich", json={"force": True})
    assert be.status_code == 200, be.text
    results = {x["finding_id"]: x for x in be.json()["results"]}
    assert ids["high"] in results
    assert "rest_bola_probe" not in results[ids["high"]]["enrichment"]["human_title"]
