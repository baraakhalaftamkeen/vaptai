"""Run lifecycle endpoints.

Creating a run commits the run AND an outbox record in one transaction (plan §6):
queue delivery can be retried without creating another run. The orchestrator worker
consumes the outbox. pause/cancel set flags the orchestrator observes at safe points.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session
from vapt_domain.enums import Role, RunStatus, TestingMode
from vapt_domain.schemas import RunCreate, RunOut
from vapt_persistence.models import (
    Approval, Engagement, Finding, FindingObservation, Outbox, Run, RunEvent, ScopeVersion,
    TestAccount,
)

from ..deps import CurrentUser, get_current_user, get_db, require_project_role

router = APIRouter(prefix="/api/v2/runs", tags=["runs"])


class RunEventOut(BaseModel):
    seq: int
    kind: str
    payload: dict
    created_at: str


def _next_seq(db: Session, run_id: str) -> int:
    rows = db.execute(select(RunEvent.seq).where(RunEvent.run_id == run_id)).scalars().all()
    return (max(rows) + 1) if rows else 1


@router.post("", response_model=RunOut, status_code=status.HTTP_201_CREATED)
def create_run(
    body: RunCreate,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    eng = db.get(Engagement, str(body.engagement_id))
    if eng is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    require_project_role(eng.project_id, user, Role.ANALYST, Role.LEAD)

    run = Run(
        engagement_id=eng.id,
        thread_id=str(uuid.uuid4()),
        status=RunStatus.QUEUED.value,
        phase="intake",
        auto_approve=bool(body.auto_approve),
    )
    db.add(run)
    db.flush()

    # Stash web credentials in Redis (same slot the webvuln node reads from) BEFORE the
    # outbox entry fires — if the operator provided them (typically on an auto-approve
    # run where the credentials-prompt approval would be bypassed), they must be
    # available when the orchestrator starts the webvuln phase. Fail-open: a Redis
    # issue here does not block run creation; the scan simply runs unauthenticated.
    creds_stashed = False
    creds_b_stashed = False
    creds_c_stashed = False
    domain_creds_stashed = False
    is_black_box = eng.testing_mode == TestingMode.BLACK_BOX.value
    is_network = eng.target_type == "network"

    web_username = body.web_username
    web_password = body.web_password
    web_username_b = body.web_username_b
    web_password_b = body.web_password_b
    web_username_c = body.web_username_c
    web_password_c = body.web_password_c

    if not is_black_box and not (web_username and web_password):
        sv = db.execute(
            select(ScopeVersion)
            .where(ScopeVersion.engagement_id == eng.id,
                   ScopeVersion.version == eng.scope_version)
        ).scalar_one_or_none()
        if sv and sv.scope:
            wc = sv.scope.get("web_credentials") or {}
            # Support both legacy {admin, users} and new {accounts} layouts.
            accounts = wc.get("accounts") or []
            admin = wc.get("admin") or {}
            if accounts:
                if accounts[0].get("username") and accounts[0].get("password"):
                    web_username = accounts[0]["username"]
                    web_password = accounts[0]["password"]
                if len(accounts) >= 2 and accounts[1].get("username"):
                    web_username_b = accounts[1]["username"]
                    web_password_b = accounts[1].get("password", "")
                if len(accounts) >= 3 and accounts[2].get("username"):
                    web_username_c = accounts[2]["username"]
                    web_password_c = accounts[2].get("password", "")
            elif admin.get("username") and admin.get("password"):
                web_username = admin["username"]
                web_password = admin["password"]
                users = wc.get("users") or []
                if len(users) >= 1 and users[0].get("username"):
                    web_username_b = users[0]["username"]
                    web_password_b = users[0].get("password", "")
                if len(users) >= 2 and users[1].get("username"):
                    web_username_c = users[1]["username"]
                    web_password_c = users[1].get("password", "")

    if not is_black_box and web_username and web_password:
        try:
            from vapt_persistence import web_credentials as wc_store
            wc_store.set_web_credentials(
                run.id, web_username.strip(), web_password)
            creds_stashed = True
            if web_username_b and web_password_b:
                wc_store.set_web_credentials_b(
                    run.id, web_username_b.strip(), web_password_b)
                creds_b_stashed = True
            if (web_username_c and web_password_c
                    and creds_b_stashed):
                wc_store.set_web_credentials_c(
                    run.id, web_username_c.strip(), web_password_c)
                creds_c_stashed = True
        except Exception:
            creds_stashed = False  # degrade to unauthenticated, don't fail the run
            creds_b_stashed = False
            creds_c_stashed = False
    # Stash domain credentials for network gray/white-box engagements (AD pentesting).
    if is_network and not is_black_box:
        d_user = body.domain_username
        d_pass = body.domain_password
        d_name = body.domain_name
        if not (d_user and d_pass and d_name):
            sv = db.execute(
                select(ScopeVersion)
                .where(ScopeVersion.engagement_id == eng.id,
                       ScopeVersion.version == eng.scope_version)
            ).scalar_one_or_none()
            if sv and sv.scope:
                dc = sv.scope.get("domain_credentials") or {}
                if dc.get("domain") and dc.get("username") and dc.get("password"):
                    d_name = d_name or dc["domain"]
                    d_user = d_user or dc["username"]
                    d_pass = d_pass or dc["password"]
        if d_user and d_pass and d_name:
            try:
                from vapt_persistence import web_credentials as wc_store2
                wc_store2.set_domain_credentials(
                    run.id, d_name.strip(), d_user.strip(), d_pass)
                domain_creds_stashed = True
            except Exception:
                domain_creds_stashed = False

    db.add(RunEvent(run_id=run.id, seq=1, kind="run.created",
                    payload={"phase": "intake",
                             "auto_approve": bool(body.auto_approve),
                             "web_credentials": "provided" if creds_stashed else "none",
                             "web_credentials_b": "provided" if creds_b_stashed else "none",
                             "web_credentials_c": "provided" if creds_c_stashed else "none",
                             "domain_credentials": "provided" if domain_creds_stashed else "none"}))
    db.add(Outbox(run_id=run.id, topic="run.start", payload={"run_id": run.id}))
    db.commit()
    db.refresh(run)
    return run


@router.get("", response_model=list[RunOut])
def list_runs(
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[RunOut]:
    runs = db.execute(select(Run)).scalars().all()
    visible: list[RunOut] = []
    for r in runs:
        eng = db.get(Engagement, r.engagement_id)
        if eng and user.role_in(eng.project_id):
            out = RunOut.model_validate(r)
            out.engagement_name = eng.name
            out.testing_mode = eng.testing_mode
            visible.append(out)
    return visible


@router.get("/{run_id}", response_model=RunOut)
def get_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> RunOut:
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)
    out = RunOut.model_validate(run)
    out.engagement_name = eng.name
    out.testing_mode = eng.testing_mode
    return out


class DiscoveryOut(BaseModel):
    subdomains: list[str]
    live_targets: list[str]
    urls: list[str]
    parameters: list[dict]
    forms: list[dict]
    technologies: list[str]
    stack: list[dict] = []             # [{label, frontend, build_tool, backend, server, waf, url, evidence}]
    open_ports: list[dict] = []        # [{port, service, product, target}]
    waf: dict | None = None            # {detected: bool, vendor: str}
    origin_ips: list[dict] = []        # [{ip, method, confidence, waf_bypassed, scanned}]


def _safe_list(val: object) -> list:
    return val if isinstance(val, list) else []


def _add_url(urls: set[str], raw: object) -> None:
    if isinstance(raw, str) and raw.startswith("http"):
        urls.add(raw)


@router.get("/{run_id}/discovery", response_model=DiscoveryOut)
def run_discovery(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> DiscoveryOut:
    """Extract discovery data (subdomains, URLs, params, forms) from run events."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)

    events = db.execute(
        select(RunEvent).where(RunEvent.run_id == run_id).order_by(RunEvent.seq)
    ).scalars().all()

    subdomains: set[str] = set()
    live_targets: set[str] = set()
    urls: set[str] = set()
    parameters: list[dict] = []
    param_seen: set[str] = set()
    forms: list[dict] = []
    technologies: set[str] = set()
    waf: dict | None = None
    origin_map: dict[str, dict] = {}   # ip -> {ip, method, confidence, waf_bypassed, scanned}

    for e in events:
        p = e.payload or {}
        kind = e.kind

        # ── WAF / CDN detection (recon context) ──
        if kind == "intake.waf_detected":
            waf = {"detected": True, "vendor": str(p.get("waf_vendor") or "unknown")}

        # ── origin IPs discovered behind the WAF/CDN ──
        if kind == "waf.origin_ips":
            for ip in _safe_list(p.get("ips")):
                origin_map.setdefault(str(ip), {"ip": str(ip), "method": "discovery",
                                                "confidence": "high",
                                                "waf_bypassed": False, "scanned": False})
        # ── origin-IP-targeted scan ran (WAF bypassed by hitting the origin directly) ──
        if kind == "probe.origin_ip_scan":
            ip = str(p.get("origin_ip") or "")
            if ip:
                ent = origin_map.setdefault(ip, {"ip": ip, "method": "ssrf/discovery",
                                                 "confidence": "high",
                                                 "waf_bypassed": False, "scanned": False})
                ent["waf_bypassed"] = True
                ent["scanned"] = True
                ent["tools"] = _safe_list(p.get("tools"))

        # ── phase events ──
        if kind == "phase.scan":
            for h in _safe_list(p.get("discovered")):
                if h:
                    live_targets.add(str(h))

        # ── action.proposed — richest source of target URLs ──
        if kind == "action.proposed":
            args = p.get("args", {}) if isinstance(p.get("args"), dict) else {}
            _add_url(urls, args.get("url"))
            _add_url(urls, args.get("target"))
            target = p.get("target", "")
            if target:
                live_targets.add(str(target))

        # ── action.executed / action.executing ──
        if kind in ("action.executed", "action.executing"):
            tool = p.get("tool", "")
            args = p.get("args", {}) if isinstance(p.get("args"), dict) else {}
            result = p.get("result", {}) if isinstance(p.get("result"), dict) else {}
            target = p.get("target", "")
            if target:
                live_targets.add(str(target))
            _add_url(urls, args.get("url"))
            _add_url(urls, args.get("target"))

            if tool in ("subfinder", "sublist3r"):
                for s in _safe_list(result.get("subdomains")):
                    subdomains.add(str(s))

            if tool == "nmap":
                t = args.get("target", "")
                if t:
                    live_targets.add(t)
                for svc in _safe_list(result.get("services")):
                    if isinstance(svc, dict):
                        product = svc.get("product", "")
                        if product:
                            technologies.add(f"{product} {svc.get('version', '')}".strip())

            if tool in ("katana", "gospider"):
                for u in _safe_list(result.get("urls")):
                    urls.add(str(u))
                for u in (args.get("urls") or "").split(","):
                    if u.strip():
                        urls.add(u.strip())

            if tool in ("arjun", "web_param_probe"):
                found = _safe_list(result.get("parameters") or result.get("params"))
                target_url = args.get("url", "") or args.get("target", "")
                for param in found:
                    key = f"{target_url}:{param}" if isinstance(param, str) else str(param)
                    if key not in param_seen:
                        param_seen.add(key)
                        parameters.append({"url": target_url, "param": param})

            if tool == "wapiti":
                for u in _safe_list(result.get("crawled_urls")):
                    urls.add(str(u))

        # ── webvuln.param_spray — discovered parameters ──
        if kind == "webvuln.param_spray":
            for hit in _safe_list(p.get("hits")):
                if isinstance(hit, dict):
                    hit_url = hit.get("url", "")
                    param = hit.get("param", "")
                    _add_url(urls, hit_url)
                    if param:
                        key = f"{hit_url}:{param}"
                        if key not in param_seen:
                            param_seen.add(key)
                            parameters.append({"url": hit_url, "param": param, "source": "param_spray"})

        # ── webvuln.form_map — form inventory + summary parsing ──
        if kind == "webvuln.form_map":
            fm = p.get("forms") or p.get("form_map") or []
            if isinstance(fm, list):
                for f in fm:
                    if isinstance(f, dict):
                        forms.append(f)
                        _add_url(urls, f.get("action") or f.get("url"))
            summary = p.get("summary", "")
            if isinstance(summary, str):
                for part in summary.split("\n"):
                    token = part.strip().split(" ")[0] if part.strip() else ""
                    _add_url(urls, token)

        # ── webvuln.authed_crawl — authenticated discovery ──
        if kind == "webvuln.authed_crawl":
            for u in _safe_list(p.get("sample")):
                _add_url(urls, u)

        # ── webvuln.js_endpoint_mining — JS-mined endpoints ──
        if kind == "webvuln.js_endpoint_mining":
            for u in _safe_list(p.get("sample")):
                _add_url(urls, u)
            for u in _safe_list(p.get("spec_endpoints_found")):
                _add_url(urls, u)

        # ── webvuln.admin_prehead — alive admin/sensitive paths ──
        if kind == "webvuln.admin_prehead":
            for u in _safe_list(p.get("alive_sample")):
                _add_url(urls, u)

        # ── webvuln.admin_wordlist_probe — dispatched probes ──
        if kind == "webvuln.admin_wordlist_probe":
            for item in _safe_list(p.get("sample")):
                if isinstance(item, dict):
                    _add_url(urls, item.get("url"))

        # ── probe.arjun_targeting — parameter-probe candidates ──
        if kind == "probe.arjun_targeting":
            for u in _safe_list(p.get("sample")):
                _add_url(urls, u)

        # ── scan.auto_filled_urls ──
        if kind == "scan.auto_filled_urls":
            for u in _safe_list(p.get("sample")):
                _add_url(urls, u)

        # ── webvuln.recon_agent.fetch — recon agent probes ──
        if kind == "webvuln.recon_agent.fetch":
            _add_url(urls, p.get("url"))

        # ── webvuln.recon_agent.body_findings ──
        if kind == "webvuln.recon_agent.body_findings":
            _add_url(urls, p.get("url"))

        # ── webvuln.authenticated — login URL ──
        if kind in ("webvuln.authenticated", "webvuln.authenticated_b", "webvuln.authenticated_c"):
            _add_url(urls, p.get("login_url"))

        # ── webvuln.llm_plan — LLM-discovered endpoints ──
        if kind == "webvuln.llm_plan":
            prompt = p.get("prompt_user", "")
            if isinstance(prompt, str):
                for token in prompt.split():
                    if token.startswith("http://") or token.startswith("https://"):
                        urls.add(token.rstrip(",").rstrip(")"))

        # ── subdomain / recon events ──
        if "subdomain" in kind.lower() or kind.startswith("recon."):
            for s in _safe_list(p.get("subdomains")):
                subdomains.add(str(s))
            for s in _safe_list(p.get("discovered")):
                if isinstance(s, str):
                    subdomains.add(s)
                elif isinstance(s, dict):
                    h = s.get("host") or s.get("subdomain", "")
                    if h:
                        subdomains.add(str(h))

    # ── technology stack (from the stack_fingerprint probe's observations) ──
    stack: list[dict] = []
    _stack_seen: set[str] = set()
    stack_rows = db.execute(
        select(FindingObservation.detail)
        .join(Finding, Finding.id == FindingObservation.finding_id)
        .where(Finding.run_id == run_id, FindingObservation.source_tool == "stack_fingerprint")
    ).scalars().all()
    for detail in stack_rows:
        if not isinstance(detail, dict):
            continue
        label = str(detail.get("stack_summary") or detail.get("frontend_label") or "").strip()
        url = str(detail.get("url") or "")
        key = f"{url}|{label}"
        if not label or key in _stack_seen:
            continue
        _stack_seen.add(key)
        stack.append({
            "label": label,
            "frontend": detail.get("frontend_label") or detail.get("frontend") or "",
            "build_tool": detail.get("build_tool") or "",
            "backend": detail.get("backend") or "",
            "server": detail.get("server") or "",
            "waf": detail.get("waf") or "",
            "url": url,
            "evidence": detail.get("evidence") or "",
        })
        # also expose the component pieces in the flat technologies list
        for piece in (detail.get("frontend_label"), detail.get("backend"), detail.get("server")):
            if piece:
                technologies.add(str(piece))

    # ── open ports (from nmap "Open port N (svc)" findings) ──
    open_ports: list[dict] = []
    _ports_seen: set[str] = set()
    port_rows = db.execute(
        select(FindingObservation.detail, Finding.title)
        .join(Finding, Finding.id == FindingObservation.finding_id)
        .where(Finding.run_id == run_id, FindingObservation.source_tool == "nmap_service_scan")
    ).all()
    for detail, ftitle in port_rows:
        d = detail if isinstance(detail, dict) else {}
        port = str(d.get("port") or "").strip()
        if not port or not port.isdigit():
            m = re.search(r"open port\s+(\d+)", str(ftitle or ""), re.I)
            port = m.group(1) if m else ""
        if not port or port in _ports_seen:
            continue
        _ports_seen.add(port)
        open_ports.append({
            "port": port,
            "service": str(d.get("service") or ""),
            "product": str(d.get("product_name") or d.get("product") or ""),
            "target": str(d.get("target") or d.get("host") or ""),
        })
    open_ports.sort(key=lambda p: int(p["port"]) if p["port"].isdigit() else 0)

    return DiscoveryOut(
        subdomains=sorted(subdomains),
        live_targets=sorted(live_targets),
        urls=sorted(urls),
        parameters=parameters[:500],
        forms=forms[:100],
        technologies=sorted(technologies),
        stack=stack,
        open_ports=open_ports,
        waf=waf,
        origin_ips=list(origin_map.values()),
    )


class TestAccountOut(BaseModel):
    id: str
    login_url: str
    username: str
    email: str
    password: str
    role: str
    source: str
    note: str
    created_at: str


@router.get("/{run_id}/test-accounts", response_model=list[TestAccountOut])
def run_test_accounts(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[TestAccountOut]:
    """Throwaway accounts the scanner created on the target during black-box self-
    registration, so the operator can see/reuse them. These are test identities on the
    authorized target — not client secrets."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)
    rows = db.execute(
        select(TestAccount).where(TestAccount.run_id == run_id).order_by(TestAccount.created_at)
    ).scalars().all()
    return [
        TestAccountOut(
            id=a.id, login_url=a.login_url or "", username=a.username or "",
            email=a.email or "", password=a.password or "", role=a.role or "user",
            source=a.source or "", note=a.note or "",
            created_at=a.created_at.isoformat() if a.created_at else "",
        )
        for a in rows
    ]


@router.get("/{run_id}/events", response_model=list[RunEventOut])
def run_events(
    run_id: str,
    after_seq: int = 0,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[RunEventOut]:
    """Monotonic run timeline. `after_seq` supports SSE-style replay from Last-Event-ID."""
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)
    events = db.execute(
        select(RunEvent).where(RunEvent.run_id == run_id, RunEvent.seq > after_seq).order_by(RunEvent.seq)
    ).scalars().all()
    return [
        RunEventOut(seq=e.seq, kind=e.kind, payload=e.payload or {}, created_at=e.created_at.isoformat())
        for e in events
    ]


class RetestOut(BaseModel):
    current_run_id: str
    prior_run_id: str
    counts: dict
    fixed: list[dict]
    still_open: list[dict]
    new: list[dict]


@router.post("/{run_id}/retest", response_model=RunOut, status_code=status.HTTP_201_CREATED)
def retest_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    """Start a new run that re-checks this one; fixes can then be compared. Writes the
    run + an outbox start intent in one transaction, like create_run."""
    prior = db.get(Run, run_id)
    if prior is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, prior.engagement_id)
    require_project_role(eng.project_id, user, Role.ANALYST, Role.LEAD)

    run = Run(
        engagement_id=eng.id, thread_id=str(uuid.uuid4()),
        status=RunStatus.QUEUED.value, phase="intake", retest_of=prior.id,
    )
    db.add(run)
    db.flush()
    db.add(RunEvent(run_id=run.id, seq=1, kind="run.created",
                    payload={"phase": "intake", "retest_of": prior.id}))
    db.add(Outbox(run_id=run.id, topic="run.start", payload={"run_id": run.id}))
    db.commit()
    db.refresh(run)
    return run


@router.get("/{run_id}/retest", response_model=RetestOut)
def retest_comparison(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> RetestOut:
    """Compare this run's confirmed findings against the run it retests."""
    from vapt_agents.retest import compare_runs

    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)
    if not run.retest_of:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "this run is not a retest of another run")
    res = compare_runs(db, run_id, run.retest_of)
    return RetestOut(
        current_run_id=res.current_run_id, prior_run_id=res.prior_run_id,
        counts=res.counts, fixed=res.fixed, still_open=res.still_open, new=res.new,
    )


@router.post("/{run_id}/pause", response_model=RunOut)
def pause_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    run = _owned_run(db, user, run_id, Role.ANALYST, Role.LEAD)
    run.status = RunStatus.PAUSED.value
    db.add(RunEvent(run_id=run.id, seq=_next_seq(db, run.id), kind="run.paused", payload={}))
    db.commit()
    db.refresh(run)
    return run


@router.post("/{run_id}/resume", response_model=RunOut)
def resume_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    """Resume a paused run. Sets it back to queued and writes a run.resume
    message to the outbox so the orchestrator picks it up."""
    run = _owned_run(db, user, run_id, Role.ANALYST, Role.LEAD)
    _RESUMABLE = (RunStatus.PAUSED.value, RunStatus.AWAITING_APPROVAL.value, RunStatus.RUNNING.value)
    if run.status not in _RESUMABLE:
        raise HTTPException(status.HTTP_409_CONFLICT, "run is not paused, awaiting approval, or stuck running")
    run.status = RunStatus.QUEUED.value
    db.add(Outbox(run_id=run.id, topic="run.resume",
                  payload={"run_id": run.id, "decision": "resume"}))
    db.add(RunEvent(run_id=run.id, seq=_next_seq(db, run.id),
                    kind="run.resumed", payload={"by": user.id}))
    db.commit()
    db.refresh(run)
    return run


_TERMINAL_STATUSES = {RunStatus.COMPLETED.value, RunStatus.CANCELLED.value, RunStatus.FAILED.value}


@router.post("/{run_id}/cancel", response_model=RunOut)
def cancel_run(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    """Cancel a run. Terminates it immediately (abandoning any paused graph): pending
    approvals are rejected and the run goes to CANCELLED. Idempotent, and it also rescues
    a run left stuck in 'cancelling'. The cancellation_requested flag is set too, so an
    in-flight graph that checks it also bails at its next safe point. (Graceful mid-run
    cooperative cancellation is BAR-31; this guarantees a cancel always reaches a terminal
    state instead of hanging.)"""
    run = _owned_run(db, user, run_id, Role.ANALYST, Role.LEAD)
    if run.status in _TERMINAL_STATUSES:
        return run   # already finished — nothing to cancel

    # Reject any pending approvals so nothing can resume this run later.
    for appr in db.query(Approval).filter(
        Approval.run_id == run.id, Approval.state == "pending"
    ).all():
        appr.state = "rejected"

    run.cancellation_requested = True
    run.status = RunStatus.CANCELLED.value
    run.phase = "cancelled"
    db.add(RunEvent(run_id=run.id, seq=_next_seq(db, run.id), kind="run.cancelled",
                    payload={"by": user.id}))
    db.commit()
    db.refresh(run)
    return run


class OTPSubmit(BaseModel):
    otp_code: str


@router.post("/{run_id}/otp", response_model=RunOut)
def submit_otp(
    run_id: str,
    body: OTPSubmit,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> Run:
    """Submit an OTP code for a run paused at a 2FA challenge."""
    run = _owned_run(db, user, run_id, Role.ANALYST, Role.LEAD)
    if run.status != "awaiting_approval":
        raise HTTPException(status.HTTP_409_CONFLICT, "run is not awaiting OTP input")
    run.status = "queued"
    db.add(Outbox(run_id=run.id, topic="run.resume",
                  payload={"run_id": run.id, "decision": "approve",
                           "otp_code": body.otp_code}))
    db.add(RunEvent(run_id=run.id, seq=_next_seq(db, run.id),
                    kind="run.otp_submitted", payload={"by": user.id}))
    db.commit()
    db.refresh(run)
    return run


def _owned_run(db: Session, user: CurrentUser, run_id: str, *roles: Role) -> Run:
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, *roles)
    return run
