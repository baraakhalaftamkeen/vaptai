"""Report finding-block rendering: CVSS (never blank + vector), CWE names,
concrete per-type reproduce steps, request/response evidence, and step alignment.
"""
from __future__ import annotations

import html as _html

from vapt_agents import report as R


def _block(f: dict) -> str:
    return _html.unescape(R._render_finding_block(f, 1))


def _block_with_members(f: dict, members: list) -> str:
    return _html.unescape(R._render_finding_block(f, 1, members))


def test_cvss_never_blank_uses_severity_fallback():
    # No catalog cvss, no measured score -> severity-calibrated value + vector.
    f = {"title": "x", "severity": "high", "framework_refs": {"cwe": ["CWE-200"]},
         "observations": [], "cvss": None, "cvss_vector": ""}
    # gather normally fills cvss; emulate the fallback path via _resolve_cvss.
    score, vector = R._resolve_cvss([], None, {}, "high")
    assert score is not None and vector.startswith("CVSS:3.1/")


def test_cvss_cell_shows_score_and_vector():
    cell = R._cvss_cell(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert "9.8" in cell and "CVSS:3.1/" in cell


def test_cwe_label_includes_name():
    assert "SQL Injection" in R._cwe_label({"cwe": ["CWE-89"]})
    assert R._cwe_label({"cwe": ["CWE-89"]}).startswith("CWE-89:")


def test_bola_write_reproduce_is_concrete():
    f = {"title": "bola_write", "severity": "critical",
         "framework_refs": {"cwe": ["CWE-639"]}, "observations": [],
         "cvss": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
         "reproduce": [s.replace("{url}", "{url}") for s in
                       __import__("vapt_agents.finding_catalog", fromlist=["x"])
                       .cvss_repro("bola_write")["reproduce"]],
         "target_url": "http://localhost:3001/api/BasketItems/1"}
    out = _block(f)
    assert "PUT request to http://localhost:3001/api/BasketItems/1" in out
    assert "quantity" in out


def test_mass_assignment_reproduce_shows_role_admin():
    from vapt_agents import finding_catalog as fc
    f = {"title": "mass_assignment", "severity": "critical",
         "framework_refs": {"cwe": ["CWE-915"]}, "observations": [],
         "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "reproduce": fc.cvss_repro("mass_assignment")["reproduce"],
         "target_url": "http://localhost:3001/api/Users"}
    out = _block(f)
    assert "POST request to http://localhost:3001/api/Users" in out
    assert '"role": "admin"' in out
    assert "role=admin" in out       # the verify step


def test_evidence_shows_request_body_and_response():
    # The captured request body + response now surface in the Proof-of-concept block.
    f = {"title": "mass_assignment", "severity": "critical", "ftype": "mass_assignment",
         "framework_refs": {"cwe": ["CWE-915"]}, "poc": {"method": "POST"},
         "observations": [{"source_tool": "mass_assign_probe", "detail": {
             "url": "http://x/api/Users", "method": "POST",
             "request_body": '{"email":"a","password":"p","role":"admin"}',
             "response": 'HTTP 201 {"role":"admin"}',
             "confirmed": True, "evidence": "privilege escalation"}}],
         "cvss": 9.8}
    out = _block(f)
    assert "POST /api/Users HTTP/1.1" in out and '"role":"admin"' in out
    assert "Proof of concept — response" in out and "HTTP 201" in out


def test_same_endpoint_assets_collapse_to_one_template():
    members = [{"title": "bola_write", "severity": "critical", "observations": [],
               "target_url": f"http://x/api/BasketItems/{i}"} for i in (1, 2, 3)]
    f = {**members[0], "framework_refs": {"cwe": ["CWE-639"]}, "cvss": 9.1}
    out = _block_with_members(f, members)
    assert "/api/BasketItems/{id}" in out
    assert "/api/BasketItems/1" not in out.split("Steps to reproduce")[0]  # not in meta
    assert "3 instances" in out


def test_distinct_endpoints_listed_separately():
    members = []
    for coll in ("Users", "Feedbacks", "BasketItems"):
        for i in (1, 2, 3):
            members.append({"title": "bola_object", "severity": "high", "observations": [],
                            "target_url": f"http://x/api/{coll}/{i}"})
    f = {**members[0], "framework_refs": {"cwe": ["CWE-639"]}, "cvss": 7.1}
    out = _block_with_members(f, members)
    assert "3 endpoints" in out
    for coll in ("Users", "Feedbacks", "BasketItems"):
        assert f"/api/{coll}/{{id}}" in out


def test_steps_alignment_splits_inline_numbering():
    # Enrichment text with an inline "2." must become two aligned <li> items.
    f = {"title": "x", "severity": "high", "framework_refs": {},
         "observations": [], "cvss": 7.5,
         "enrichment": {"steps_to_reproduce":
                        "1. Do the first thing. 2. Verify the second thing."}}
    out = _block(f)
    assert out.count("<li>") >= 2
    assert "Verify the second thing" in out


def test_poc_request_matches_finding_type_not_default_get():
    # auth_bypass -> a POST login request with the SQLi body, NOT a misleading GET.
    from vapt_agents import finding_catalog as fc
    f = {"title": "auth_bypass", "severity": "critical", "ftype": "auth_bypass",
         "framework_refs": {"cwe": ["CWE-287"]}, "cvss": 9.8,
         "poc": fc.poc_for("auth_bypass"), "observations": [],
         "target_url": "http://localhost:3001/rest/user/login"}
    out = _block(f)
    assert "Proof of concept — request" in out
    assert "POST /rest/user/login HTTP/1.1" in out
    assert "OR 1=1--" in out
    assert "GET /rest/user/login" not in out


def test_poc_uses_captured_request_and_response_when_present():
    f = {"title": "bola_write", "severity": "critical", "ftype": "bola_write",
         "framework_refs": {"cwe": ["CWE-639"]}, "cvss": 9.1,
         "poc": {"method": "PUT"},
         "observations": [{"source_tool": "rest_bola_probe", "detail": {
             "url": "http://localhost:3001/api/BasketItems/2", "method": "PUT",
             "request_body": '{"quantity": 99}', "response": "HTTP 200 {\"quantity\":99}",
             "confirmed": True, "evidence": "write-authorization broken"}}],
         "target_url": "http://localhost:3001/api/BasketItems/2"}
    out = _block(f)
    assert "PUT /api/BasketItems/2 HTTP/1.1" in out
    assert '{"quantity": 99}' in out
    assert "Proof of concept — response" in out and "HTTP 200" in out
