"""Regression: base-app/login probes dispatched with empty args used to crash the broker
with ValueError (lost auth/session/CSRF coverage). They must be seeded with the base URL and
produce a valid argv."""
from __future__ import annotations

import pytest

import vapt_persistence.db as dbmod
from vapt_agents import phases
from vapt_agents.runscope import RunScope
from vapt_domain.enums import TestingMode
from vapt_persistence import Base, init_engine
from vapt_persistence.models import Engagement, Project, Run
from vapt_tools import REGISTRY


@pytest.fixture()
def dbscope(tmp_path):
    init_engine(f"sqlite:///{tmp_path}/seed.db")
    Base.metadata.create_all(dbmod.get_engine())
    s = dbmod.SessionLocal()
    p = Project(name="P"); s.add(p); s.flush()
    e = Engagement(project_id=p.id, name="Lab", testing_mode="black_box", target_type="web")
    s.add(e); s.flush()
    r = Run(engagement_id=e.id, thread_id="t", status="running"); s.add(r); s.flush()
    s.commit()
    scope = RunScope(run_id=r.id, testing_mode=TestingMode.BLACK_BOX, target="localhost",
                     domains=["localhost"], ip_cidrs=[], allowed_action_classes=[])
    yield s, scope
    s.close()


@pytest.mark.parametrize("tool,urlarg", [
    ("auth_bypass_probe", "url"),
    ("weak_cred_probe", "url"),
    ("session_probe", "login_url"),
    ("auth_lifecycle_probe", "login_url"),
])
def test_login_probe_seeded_and_builds_argv(dbscope, tool, urlarg):
    s, scope = dbscope
    args: dict = {}
    res = phases.seed_base_url_args(s, scope, tool, args)
    assert res["action"] == "seeded"
    assert args[urlarg].startswith("http") and args["target"] == "localhost"
    # The seeded args now build a valid argv — no ValueError (the original crash).
    argv = REGISTRY.get(tool).build_argv(args)
    assert argv and tool.split("_")[0] in " ".join(argv).lower() or argv[0]


def test_csrf_probe_seeded_with_urls(dbscope):
    s, scope = dbscope
    args: dict = {}
    assert phases.seed_base_url_args(s, scope, "csrf_probe", args)["action"] == "seeded"
    assert args["urls"].startswith("http")
    assert REGISTRY.get("csrf_probe").build_argv(args)       # no ValueError


def test_existing_url_is_not_overwritten(dbscope):
    s, scope = dbscope
    args = {"url": "http://localhost:8081/login", "target": "localhost"}
    assert phases.seed_base_url_args(s, scope, "auth_bypass_probe", args)["action"] == "na"
    assert args["url"] == "http://localhost:8081/login"


def test_non_base_url_tool_is_untouched(dbscope):
    s, scope = dbscope
    args: dict = {}
    assert phases.seed_base_url_args(s, scope, "nmap_service_scan", args)["action"] == "na"
    assert args == {}


def test_empty_args_crash_without_seeding(dbscope):
    # Documents the original bug: without a url the builder raises ValueError.
    with pytest.raises(ValueError):
        REGISTRY.get("auth_bypass_probe").build_argv({"target": "localhost"})
