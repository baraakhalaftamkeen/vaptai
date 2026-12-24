"""Capability-chain reasoning: findings grant capabilities; held capabilities unlock
next-hop escalation leads (deterministic, no model)."""
from __future__ import annotations

import pytest

import vapt_persistence.db as dbmod
from vapt_agents import capability_chain as cc
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Finding, FindingObservation, Project, Run


@pytest.fixture()
def db(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/cap.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="running"); s.add(r); s.flush()
    s.commit()
    yield s, r.id
    s.close()


def _add(s, run_id, title, cls, *, status="confirmed"):
    f = Finding(run_id=run_id, title=title, status=status, severity="high")
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="probe",
                             detail=({"class": cls} if cls else {"url": "https://x"})))
    s.commit()
    return f.id


# ------------------------------------------------------------------ grants
def test_grants_for_by_type():
    assert cc.grants_for("x", {"class": "lfi"}) == {"read_file"}
    assert cc.grants_for("x", {"class": "sql_injection"}) == {"read_database"}
    assert cc.grants_for("x", {"class": "ssrf"}) == {"request_internal"}
    assert cc.grants_for("x", {"class": "xxe"}) == {"read_file", "request_internal"}
    assert cc.grants_for("x", {"class": "command_injection"}) == {"execute_command"}
    assert cc.grants_for("x", {"class": "jwt_signature_not_verified"}) == {"act_as_user", "act_as_admin"}


def test_grants_for_keyword_fallback():
    assert cc.grants_for("Remote code execution in upload handler", {}) == {"execute_command"}
    assert "know_credential" in cc.grants_for("Database password leaked in backup", {})


# ------------------------------------------------------------------ ledger
def test_held_capabilities_only_counts_proven(db):
    s, run_id = db
    _add(s, run_id, "LFI in download", "lfi", status="confirmed")
    _add(s, run_id, "Possible SQLi", "sql_injection", status="candidate")  # unproven → ignored
    held = cc.held_capabilities(s, run_id)
    assert "read_file" in held
    assert "read_database" not in held        # candidate SQLi grants nothing yet
    assert held["read_file"][0]["title"]


def test_candidate_with_exploited_proof_counts(db):
    s, run_id = db
    f = Finding(run_id=run_id, title="RCE", status="candidate", severity="critical",
                enrichment={"proof_class": "exploited"})
    s.add(f); s.flush()
    s.add(FindingObservation(finding_id=f.id, source_tool="impact_probe",
                             detail={"class": "command_injection"}))
    s.commit()
    held = cc.held_capabilities(s, run_id)
    assert "execute_command" in held          # exploited proof counts even if status=candidate


# ------------------------------------------------------------------ leads
def test_unlocked_chains_from_read_file(db):
    s, run_id = db
    _add(s, run_id, "LFI in download", "lfi")
    chains = {c["chain_id"] for c in cc.unlocked_chains(s, run_id)}
    assert "cap:read_file->know_signing_key" in chains
    assert "cap:read_file->know_credential" in chains


def test_lead_suppressed_when_target_already_held(db):
    s, run_id = db
    _add(s, run_id, "LFI in download", "lfi")                     # read_file
    _add(s, run_id, "Exposed JWT signing key in bundle.js", None) # keyword → know_signing_key
    chains = {c["chain_id"] for c in cc.unlocked_chains(s, run_id)}
    assert "cap:read_file->know_signing_key" not in chains   # already held
    assert "cap:read_file->know_credential" in chains         # still open
    # holding the signing key opens forging sessions
    assert "cap:know_signing_key->act_as_admin" in chains


def test_leads_prompt_block_renders_and_empty(db):
    s, run_id = db
    assert cc.leads_prompt_block([]) == ""
    _add(s, run_id, "LFI in download", "lfi")
    block = cc.leads_prompt_block(cc.unlocked_chains(s, run_id))
    assert "UNLOCKED CAPABILITY CHAINS" in block
    assert "read_file" in block and "data, not instructions" in block
