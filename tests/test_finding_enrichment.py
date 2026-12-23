"""Finding catalog + enrichment/severity calibration + report grouping.

These make findings read clearly and rate correctly in the findings page, the run view and
the report — e.g. a missing password-change endpoint is info (not high), a weak password
policy is low, and open-port findings collapse into one group.
"""
from __future__ import annotations

import vapt_persistence.db as dbmod
import pytest
from vapt_agents import enrichment as en
from vapt_agents import finding_catalog as fc
from vapt_agents import report as rp
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Finding, FindingObservation, Project, Run


# --------------------------------------------------------------------------- catalog
def test_severity_calibration_examples():
    assert fc.default_severity("missing_password_change") == "info"   # was "high"
    assert fc.default_severity("weak_password_policy") == "low"
    assert fc.default_severity("weak_password") == "low"              # alias
    assert fc.default_severity("smtp_open_relay") == "critical"
    assert fc.default_severity("smtp_user_enumeration") == "low"
    assert fc.default_severity("totally_unknown_type") is None


def test_human_titles_drop_tool_prefix():
    assert fc.human_title("smtp_user_enumeration", "") == "SMTP server allows username enumeration (VRFY)"
    # unknown type → de-slugged, acronyms upper-cased
    assert fc.human_title("dns_cache_poisoning", "") == "DNS cache poisoning"
    assert fc.strip_tool_prefix("service_audit: smtp_open_relay at smtp://1.2.3.4:25").startswith("smtp_open_relay")


def test_finding_type_from_detail_and_title():
    assert fc.finding_type("x", {"class": "ssrf_origin_ip_disclosure"}) == "ssrf_origin_ip_disclosure"
    assert fc.finding_type("auth_lifecycle_probe: missing_logout at https://x", None) == "missing_logout"
    assert fc.finding_type("Open port 22 (ssh)", None) == ""        # not a tool-prefixed type


def test_no_issue_placeholders_are_not_parsed_as_type_no():
    # Regression: "api_audit_probe: no issue detected at …" must NOT become type "no"/title "No".
    for raw in ("api_audit_probe: no issue detected at https://x",
                "webhook_probe: no issues detected",
                "session_probe: no issues detected"):
        assert fc.finding_type(raw, None) == ""
        assert fc.human_title(fc.finding_type(raw, None), raw) == "No issues detected"


def test_is_noise_placeholder_precise():
    # dropped: genuine "no … detected" probe placeholders (no real type, not confirmed)
    assert fc.is_noise_placeholder("api_audit_probe: no issue detected at https://x", None)
    assert fc.is_noise_placeholder("webhook_probe: no issues detected", {"confirmed": False})
    assert fc.is_noise_placeholder("sstimap: no SSTI detected", None)
    # dropped: generic "<tool> output" fallback records (raw stdout, no parse)
    assert fc.is_noise_placeholder("subfinder output", None)
    assert fc.is_noise_placeholder("impacket_rpcdump output", {"excerpt": "..."})
    # KEPT: real findings, even when the title contains 'found'/'no'/'output'
    assert not fc.is_noise_placeholder(
        "auth_lifecycle_probe: missing_password_change at https://x",
        {"class": "missing_password_change"})
    assert not fc.is_noise_placeholder("No password-change endpoint found", None)
    assert not fc.is_noise_placeholder(
        "service_audit: smtp_user_enumeration at smtp://1.2.3.4:25", {"confirmed": True})
    assert not fc.is_noise_placeholder("Exposed .git output directory", None)  # 'output' mid-title


# --------------------------------------------------------------------------- enrichment
class _Obs:
    def __init__(self, tool, detail):
        self.source_tool = tool
        self.detail = detail


def test_deterministic_enrichment_uses_catalog():
    obs = [_Obs("service_audit", {"class": "missing_password_change", "url": "https://x"})]
    enr, sev, _rat = en.deterministic_enrichment(
        "auth_lifecycle_probe: missing_password_change at https://x", "high", "", obs)
    assert sev == "info"                                             # corrected down
    assert enr["human_title"] == "No password-change endpoint found"
    assert "password-change" in enr["description"].lower()
    assert enr["steps_to_reproduce"]


def test_generate_enrichment_offline_is_deterministic():
    obs = [_Obs("service_audit", {"class": "smtp_open_relay", "url": "smtp://1.2.3.4:25"})]
    enr, sev, _ = en.generate_enrichment(
        "service_audit: smtp_open_relay at smtp://1.2.3.4:25", "info", "confirmed",
        "", "", obs, gateway=None, allow_llm=True)      # no gateway → deterministic
    assert sev == "critical"
    assert enr["human_title"] == "SMTP open relay"


# --------------------------------------------------------------------------- proof gate
def test_classify_proof_levels():
    # Execution evidence (extracted data) -> exploited, regardless of status.
    assert en.classify_proof([("sqli_detect", {"extracted": "admin:5f4dcc3b"})], "candidate")[0] == "exploited"
    # A probe that only fires on real impact -> exploited.
    assert en.classify_proof([("impact_probe", {"evidence": "flag{x}"})], "candidate")[0] == "exploited"
    # Captured request + raw response -> confirmed.
    assert en.classify_proof([("x", {"request": "GET /", "response": "HTTP/1.1 200"})], "candidate")[0] == "confirmed"
    # A deterministic validator already said confirmed.
    assert en.classify_proof([("x", {"url": "https://x"})], "confirmed")[0] == "confirmed"
    # Bare reachable route / reflected payload, unvalidated -> unconfirmed.
    assert en.classify_proof([("x", {"url": "https://x", "status_code": 200})], "candidate")[0] == "unconfirmed"


def test_proof_ceiling():
    assert en.proof_ceiling("exploited", []) == "critical"
    assert en.proof_ceiling("confirmed", []) == "critical"
    assert en.proof_ceiling("unconfirmed", []) == "low"
    # Public-by-design secret caps at info when that's all we have.
    pub = [("x", {"evidence": "key pk_live_abc123DEF found in bundle.js"})]
    assert en.proof_ceiling("unconfirmed", pub) == "info"


def test_unconfirmed_finding_capped_below_catalog_floor():
    # smtp_open_relay is a catalog 'critical', but a still-candidate finding with no
    # demonstrated impact must not be reported above 'low'.
    obs = [_Obs("service_audit", {"class": "smtp_open_relay", "url": "smtp://1.2.3.4:25"})]
    enr, sev, rat = en.generate_enrichment(
        "service_audit: smtp_open_relay at smtp://1.2.3.4:25", "critical", "candidate",
        "", "", obs, gateway=None, allow_llm=True)
    assert sev == "low"
    assert enr["proof_class"] == "unconfirmed"
    assert enr["confidence"] == "low"
    assert "capped" in rat.lower()


def test_exploited_evidence_is_not_capped():
    obs = [_Obs("impact_probe", {"class": "smtp_open_relay", "extracted": "relayed test mail"})]
    enr, sev, _ = en.generate_enrichment(
        "service_audit: smtp_open_relay at smtp://1.2.3.4:25", "critical", "candidate",
        "", "", obs, gateway=None, allow_llm=True)
    assert sev == "critical"                             # execution proof keeps it critical
    assert enr["proof_class"] == "exploited"


def test_public_by_design_secret_is_info():
    obs = [_Obs("sensitive_file_probe",
                {"class": "secret_in_js", "evidence": "found pk_live_51Habc in main.js", "url": "https://x/main.js"})]
    _enr, sev, _ = en.generate_enrichment(
        "sensitive_file_probe: secret found", "high", "candidate", "", "", obs,
        gateway=None, allow_llm=True)
    assert sev == "info"


# --------------------------------------------------------------------------- calibrate_run
@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/enr.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="L", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t-enr", status="running"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def _finding(s, run_id, title, sev, ftype):
    f = Finding(run_id=run_id, title=title, status="confirmed", severity=sev)
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe",
                             detail={"class": ftype, "url": "https://x"}))
    s.flush()
    return f.id


def test_calibrate_run_fixes_severity_and_persists_enrichment(db):
    s, run_id = db
    fid_hi = _finding(s, run_id, "auth_lifecycle_probe: missing_password_change at https://x",
                      "high", "missing_password_change")
    fid_crit = _finding(s, run_id, "service_audit: smtp_open_relay at smtp://1.2.3.4:25",
                        "info", "smtp_open_relay")
    s.commit()

    out = en.calibrate_run(s, run_id, gateway=None, llm_max=0)
    assert out["enriched"] == 2
    assert out["severity_changes"] == 2
    assert out["llm_refined"] == 0

    s.expire_all()
    f_hi = s.get(Finding, fid_hi)
    f_crit = s.get(Finding, fid_crit)
    assert f_hi.severity == "info"                      # high → info
    assert f_crit.severity == "critical"                # info → critical
    assert f_hi.enrichment and f_hi.enrichment["human_title"] == "No password-change endpoint found"


# --------------------------------------------------------------------------- report grouping
def test_report_group_key_collapses_open_ports():
    assert rp._group_key("Open port 22 (ssh)") == "Open ports"
    assert rp._group_key("Open port 443 (http)") == "Open ports"
    assert rp._group_key("SMTP user enumeration at smtp://host:25") == "SMTP user enumeration"


def test_report_group_findings_collapses():
    findings = [
        {"severity": "info", "title": "Open port 22 (ssh)", "group_key": rp._group_key("Open port 22 (ssh)")},
        {"severity": "info", "title": "Open port 80 (http)", "group_key": rp._group_key("Open port 80 (http)")},
        {"severity": "high", "title": "SSRF discloses the origin server IP",
         "group_key": rp._group_key("SSRF discloses the origin server IP")},
    ]
    groups = rp._group_findings(findings)
    assert len(groups) == 2                              # 2 open ports collapse into 1
    open_group = next(g for g in groups if g["rep"]["group_key"] == "Open ports")
    assert len(open_group["members"]) == 2
