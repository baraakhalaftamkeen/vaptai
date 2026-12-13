"""Skills API — browse, create, update, and delete skills.

Skills are loaded from SKILL.md files at import time. The CRUD endpoints write
to the filesystem and hot-reload the in-memory registry so changes are
reflected without restarting. Usage is recorded by the planner during runs.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from vapt_domain.enums import Role
from vapt_persistence.models import SkillUsage

from ..deps import CurrentUser, get_current_user, get_db, require_project_role

try:
    from vapt_skills import SKILL_REGISTRY
    from vapt_skills.registry import _LIBRARY_DIR, _parse_skill_file, SkillLoadError
except Exception:
    SKILL_REGISTRY = None  # type: ignore[assignment]
    _LIBRARY_DIR = None  # type: ignore[assignment]
    _parse_skill_file = None  # type: ignore[assignment]
    SkillLoadError = RuntimeError  # type: ignore[assignment,misc]

router = APIRouter(prefix="/api/v2/skills", tags=["skills"])


class SkillOut(BaseModel):
    id: str
    title: str
    phase: str
    when_to_use: str
    tools_available: list[str]
    target_kinds: list[str]
    auth_sensitive: bool
    mitre_attack: list[str]
    cwe: list[str]
    owasp: list[str]
    confidence: str
    version: int
    parameters: dict
    usage_count: int = 0


class SkillDetailOut(SkillOut):
    body: str


class SkillUsageOut(BaseModel):
    id: str
    skill_id: str
    phase: str
    tool_ids: list[str]
    influence: str
    created_at: str


def _spec_to_out(spec, usage_count: int = 0) -> dict:
    return {
        "id": spec.id,
        "title": spec.title,
        "phase": spec.phase,
        "when_to_use": spec.when_to_use,
        "tools_available": list(spec.tools_available),
        "target_kinds": list(spec.target_kinds),
        "auth_sensitive": spec.auth_sensitive,
        "mitre_attack": list(spec.mitre_attack),
        "cwe": list(spec.cwe),
        "owasp": list(spec.owasp),
        "confidence": spec.confidence,
        "version": spec.version,
        "parameters": getattr(spec, "parameters", {}),
        "usage_count": usage_count,
    }


@router.get("", response_model=list[SkillOut])
def list_skills(
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[SkillOut]:
    """List all loaded skills with global usage counts."""
    if SKILL_REGISTRY is None:
        return []

    counts_q = (
        select(SkillUsage.skill_id, func.count(SkillUsage.id).label("cnt"))
        .group_by(SkillUsage.skill_id)
    )
    count_map: dict[str, int] = {}
    for row in db.execute(counts_q).all():
        count_map[row[0]] = row[1]

    result = []
    for spec in sorted(SKILL_REGISTRY.all(), key=lambda s: (s.phase, s.id)):
        result.append(SkillOut(**_spec_to_out(spec, count_map.get(spec.id, 0))))
    return result


@router.get("/{skill_id}", response_model=SkillDetailOut)
def get_skill(
    skill_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> SkillDetailOut:
    """Get a single skill's full detail including body and usage count."""
    if SKILL_REGISTRY is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "skill registry not loaded")
    try:
        spec = SKILL_REGISTRY.get(skill_id)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"skill {skill_id!r} not found")

    cnt = db.execute(
        select(func.count(SkillUsage.id)).where(SkillUsage.skill_id == skill_id)
    ).scalar() or 0

    data = _spec_to_out(spec, cnt)
    data["body"] = spec.body
    return SkillDetailOut(**data)


@router.get("/runs/{run_id}/skill-usage", response_model=list[SkillUsageOut])
def run_skill_usage(
    run_id: str,
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> list[SkillUsageOut]:
    """Which skills influenced a specific run."""
    from vapt_persistence.models import Engagement, Run

    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    eng = db.get(Engagement, run.engagement_id)
    require_project_role(eng.project_id, user, Role.VIEWER, Role.ANALYST, Role.LEAD, Role.REVIEWER)

    rows = db.execute(
        select(SkillUsage)
        .where(SkillUsage.run_id == run_id)
        .order_by(SkillUsage.created_at)
    ).scalars().all()

    result = []
    for r in rows:
        try:
            tool_ids = json.loads(r.tool_ids) if r.tool_ids else []
        except (json.JSONDecodeError, TypeError):
            tool_ids = []
        result.append(SkillUsageOut(
            id=r.id,
            skill_id=r.skill_id,
            phase=r.phase,
            tool_ids=tool_ids,
            influence=r.influence or "",
            created_at=r.created_at.isoformat(),
        ))
    return result


# --------------------------------------------------------------------------- #
# Skill CRUD
# --------------------------------------------------------------------------- #

class SkillCreateIn(BaseModel):
    id: str
    title: str
    phase: str
    when_to_use: str
    tools_available: list[str]
    target_kinds: list[str] = []
    auth_sensitive: bool = False
    mitre_attack: list[str] = []
    cwe: list[str] = []
    owasp: list[str] = []
    confidence: str = "medium"
    version: int = 1
    parameters: dict = {}
    body: str = ""


class SkillUpdateIn(BaseModel):
    title: str | None = None
    when_to_use: str | None = None
    tools_available: list[str] | None = None
    target_kinds: list[str] | None = None
    auth_sensitive: bool | None = None
    mitre_attack: list[str] | None = None
    cwe: list[str] | None = None
    owasp: list[str] | None = None
    confidence: str | None = None
    version: int | None = None
    parameters: dict | None = None
    body: str | None = None


def _skill_to_md(data: dict, body: str) -> str:
    """Render a skill dict + body back to a SKILL.md file."""
    import yaml
    front = {k: v for k, v in data.items() if k != "body" and v is not None}
    for k in ("tools_available", "target_kinds", "mitre_attack", "cwe", "owasp"):
        if k in front and isinstance(front[k], (list, tuple)):
            front[k] = list(front[k])
    yml = yaml.dump(front, default_flow_style=False, sort_keys=False, allow_unicode=True)
    return f"---\n{yml}---\n\n{body}\n"


@router.post("", response_model=SkillDetailOut, status_code=status.HTTP_201_CREATED)
def create_skill(
    body_in: SkillCreateIn,
    user: CurrentUser = Depends(get_current_user),
) -> SkillDetailOut:
    """Create a new skill by writing a SKILL.md file and hot-reloading the registry."""
    if SKILL_REGISTRY is None or _LIBRARY_DIR is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "skill registry not loaded")

    if not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", body_in.id):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "id must be kebab-case")

    try:
        SKILL_REGISTRY.get(body_in.id)
        raise HTTPException(status.HTTP_409_CONFLICT, f"skill {body_in.id!r} already exists")
    except KeyError:
        pass

    phase_dir = _LIBRARY_DIR / body_in.phase
    phase_dir.mkdir(parents=True, exist_ok=True)
    fname = body_in.id.removeprefix(f"{body_in.phase}-") + ".md"
    file_path = phase_dir / fname

    data = body_in.model_dump(exclude={"body"})
    content = _skill_to_md(data, body_in.body)
    file_path.write_text(content, encoding="utf-8")

    try:
        spec = _parse_skill_file(file_path, _LIBRARY_DIR)
        SKILL_REGISTRY.replace(spec)
    except (SkillLoadError, Exception) as e:
        file_path.unlink(missing_ok=True)
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"validation failed: {e}")

    out = _spec_to_out(spec, 0)
    out["body"] = spec.body
    return SkillDetailOut(**out)


@router.put("/{skill_id}", response_model=SkillDetailOut)
def update_skill(
    skill_id: str,
    body_in: SkillUpdateIn,
    user: CurrentUser = Depends(get_current_user),
) -> SkillDetailOut:
    """Update an existing skill's metadata and/or body."""
    if SKILL_REGISTRY is None or _LIBRARY_DIR is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "skill registry not loaded")

    try:
        old = SKILL_REGISTRY.get(skill_id)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"skill {skill_id!r} not found")

    data: dict = {
        "id": old.id,
        "title": body_in.title if body_in.title is not None else old.title,
        "phase": old.phase,
        "when_to_use": body_in.when_to_use if body_in.when_to_use is not None else old.when_to_use,
        "tools_available": list(body_in.tools_available if body_in.tools_available is not None else old.tools_available),
        "target_kinds": list(body_in.target_kinds if body_in.target_kinds is not None else old.target_kinds),
        "auth_sensitive": body_in.auth_sensitive if body_in.auth_sensitive is not None else old.auth_sensitive,
        "mitre_attack": list(body_in.mitre_attack if body_in.mitre_attack is not None else old.mitre_attack),
        "cwe": list(body_in.cwe if body_in.cwe is not None else old.cwe),
        "owasp": list(body_in.owasp if body_in.owasp is not None else old.owasp),
        "confidence": body_in.confidence if body_in.confidence is not None else old.confidence,
        "version": body_in.version if body_in.version is not None else old.version,
        "parameters": body_in.parameters if body_in.parameters is not None else old.parameters,
    }
    body_text = body_in.body if body_in.body is not None else old.body

    file_path = Path(old.source_path)
    if not file_path.is_absolute():
        file_path = _LIBRARY_DIR / file_path

    content = _skill_to_md(data, body_text)
    file_path.write_text(content, encoding="utf-8")

    try:
        spec = _parse_skill_file(file_path, _LIBRARY_DIR)
        SKILL_REGISTRY.replace(spec)
    except (SkillLoadError, Exception) as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"validation failed: {e}")

    out = _spec_to_out(spec, 0)
    out["body"] = spec.body
    return SkillDetailOut(**out)


@router.delete("/{skill_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_skill(
    skill_id: str,
    user: CurrentUser = Depends(get_current_user),
) -> None:
    """Delete a skill's file and unregister it."""
    if SKILL_REGISTRY is None or _LIBRARY_DIR is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "skill registry not loaded")

    try:
        old = SKILL_REGISTRY.get(skill_id)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"skill {skill_id!r} not found")

    file_path = Path(old.source_path)
    if not file_path.is_absolute():
        file_path = _LIBRARY_DIR / file_path

    file_path.unlink(missing_ok=True)
    SKILL_REGISTRY.unregister(skill_id)
