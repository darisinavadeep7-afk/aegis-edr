"""Incident management, evidence, timeline, and export endpoints."""

from datetime import UTC, datetime
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.db.session import get_db
from app.models.incident import Evidence, Incident
from app.services.audit_service import record_audit_event
from app.services.incident_service import (
    build_incident_timeline,
    correlate_open_alerts,
    create_incident,
    get_authorized_incident,
)

router = APIRouter(prefix="/incidents", tags=["Incidents"])

IncidentStatus = Literal[
    "new", "investigating", "contained", "resolved", "closed", "false_positive"
]


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=4000)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "high"
    alert_ids: list[uuid.UUID] = Field(default_factory=list)
    assigned_user_id: uuid.UUID | None = None
    root_cause_hypothesis: str | None = None


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None
    assigned_user_id: uuid.UUID | None = None
    root_cause_hypothesis: str | None = None
    append_note: str | None = Field(default=None, min_length=1, max_length=4000)


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    title: str
    description: str
    severity: str
    status: str
    assigned_user_id: uuid.UUID | None
    root_cause_hypothesis: str | None
    analyst_notes: list
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class EvidenceCreate(BaseModel):
    evidence_type: str = Field(min_length=2, max_length=64)
    summary: str = Field(min_length=3, max_length=4000)
    artifact_sha256: str | None = Field(default=None, max_length=64)
    metadata_json: dict = Field(default_factory=dict)


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    evidence_type: str
    summary: str
    artifact_sha256: str | None
    metadata_json: dict
    created_at: datetime


@router.get("", response_model=list[IncidentOut])
async def list_incidents(
    organization_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> list[IncidentOut]:
    stmt = select(Incident).order_by(Incident.created_at.desc()).limit(100)
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(Incident.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(Incident.organization_id == target_org)

    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)

    rows = (await db.execute(stmt)).scalars().all()
    return [IncidentOut.model_validate(r) for r in rows]


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_new_incident(
    payload: IncidentCreate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> IncidentOut:
    inc = await create_incident(
        db,
        organization_id=ctx.organization.id,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        alert_ids=payload.alert_ids,
        assigned_user_id=payload.assigned_user_id,
        root_cause_hypothesis=payload.root_cause_hypothesis,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    return IncidentOut.model_validate(inc)


@router.post("/correlate", response_model=list[IncidentOut])
async def auto_correlate(
    ctx: AuthContext = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> list[IncidentOut]:
    created = await correlate_open_alerts(
        db,
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    return [IncidentOut.model_validate(i) for i in created]


@router.get("/{incident_id}", response_model=IncidentOut)
async def get_incident(
    incident_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> IncidentOut:
    inc = await get_authorized_incident(
        db,
        incident_id=incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
    return IncidentOut.model_validate(inc)


@router.patch("/{incident_id}", response_model=IncidentOut)
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> IncidentOut:
    inc = await get_authorized_incident(
        db,
        incident_id=incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
    if payload.status is not None:
        inc.status = payload.status
        if payload.status in ("closed", "resolved", "false_positive"):
            inc.closed_at = datetime.now(UTC)
    if payload.severity is not None:
        inc.severity = payload.severity
    if payload.assigned_user_id is not None:
        inc.assigned_user_id = payload.assigned_user_id
    if payload.root_cause_hypothesis is not None:
        inc.root_cause_hypothesis = payload.root_cause_hypothesis
    if payload.append_note:
        notes = list(inc.analyst_notes or [])
        notes.append(
            {
                "author_email": ctx.user.email,
                "note": payload.append_note,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )
        inc.analyst_notes = notes

    await record_audit_event(
        db,
        action="incident.updated",
        resource_type="incident",
        resource_id=str(inc.id),
        organization_id=inc.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    await db.refresh(inc)
    return IncidentOut.model_validate(inc)


@router.post(
    "/{incident_id}/evidence",
    response_model=EvidenceOut,
    status_code=status.HTTP_201_CREATED,
)
async def add_evidence(
    incident_id: uuid.UUID,
    payload: EvidenceCreate,
    ctx: AuthContext = Depends(require_permissions("incidents:write")),
    db: AsyncSession = Depends(get_db),
) -> EvidenceOut:
    inc = await get_authorized_incident(
        db,
        incident_id=incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
    ev = Evidence(
        organization_id=inc.organization_id,
        incident_id=inc.id,
        evidence_type=payload.evidence_type,
        summary=payload.summary,
        artifact_sha256=payload.artifact_sha256,
        metadata_json=payload.metadata_json,
    )
    db.add(ev)
    await db.commit()
    await db.refresh(ev)
    return EvidenceOut.model_validate(ev)


@router.get("/{incident_id}/timeline")
async def get_timeline(
    incident_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    inc = await get_authorized_incident(
        db,
        incident_id=incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
    return await build_incident_timeline(db, incident=inc)


@router.get("/{incident_id}/export")
async def export_incident(
    incident_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    inc = await get_authorized_incident(
        db,
        incident_id=incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
    timeline = await build_incident_timeline(db, incident=inc)
    return {
        "incident": IncidentOut.model_validate(inc).model_dump(mode="json"),
        "timeline": timeline,
        "exported_at": datetime.now(UTC).isoformat(),
        "exported_by": ctx.user.email,
    }
