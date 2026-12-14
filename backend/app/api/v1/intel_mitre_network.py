"""Threat intelligence, STIX 2.1 ingestion, network threat, and MITRE ATT&CK routes."""

from datetime import datetime
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.detection import ThreatIndicator
from app.services.threat_intel_service import (
    analyze_network_threats,
    get_mitre_coverage,
    import_stix_bundle,
    upsert_indicator,
)

router = APIRouter(tags=["Threat Intel, Network & MITRE"])


class ThreatIndicatorCreate(BaseModel):
    indicator_value: str = Field(min_length=2, max_length=512)
    indicator_type: Literal["ip", "domain", "sha256", "url"]
    source: str = Field(min_length=2, max_length=128)
    is_verified_intel: bool = True
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    expires_at: datetime | None = None


class ThreatIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID | None
    indicator_value: str
    indicator_type: str
    source: str
    is_verified_intel: bool
    confidence: float
    first_seen_at: datetime
    last_seen_at: datetime
    expires_at: datetime | None


class STIXImportRequest(BaseModel):
    source_name: str = Field(default="STIX-2.1-Feed", min_length=2, max_length=128)
    bundle: dict


@router.get("/threat-intel/indicators", response_model=list[ThreatIndicatorOut])
async def list_indicators(
    indicator_type: str | None = Query(default=None),
    verified_only: bool = Query(default=False),
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> list[ThreatIndicatorOut]:
    stmt = (
        select(ThreatIndicator)
        .where(
            (ThreatIndicator.organization_id.is_(None))
            | (ThreatIndicator.organization_id == ctx.organization.id)
        )
        .order_by(ThreatIndicator.last_seen_at.desc())
        .limit(200)
    )
    if indicator_type:
        stmt = stmt.where(ThreatIndicator.indicator_type == indicator_type)
    if verified_only:
        stmt = stmt.where(ThreatIndicator.is_verified_intel.is_(True))

    rows = (await db.execute(stmt)).scalars().all()
    return [ThreatIndicatorOut.model_validate(r) for r in rows]


@router.post(
    "/threat-intel/indicators",
    response_model=ThreatIndicatorOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_indicator(
    payload: ThreatIndicatorCreate,
    ctx: AuthContext = Depends(require_permissions("alerts:write")),
    db: AsyncSession = Depends(get_db),
) -> ThreatIndicatorOut:
    ind = await upsert_indicator(
        db,
        organization_id=ctx.organization.id,
        indicator_value=payload.indicator_value,
        indicator_type=payload.indicator_type,
        source=payload.source,
        is_verified_intel=payload.is_verified_intel,
        confidence=payload.confidence,
        expires_at=payload.expires_at,
    )
    await db.commit()
    await db.refresh(ind)
    return ThreatIndicatorOut.model_validate(ind)


@router.delete("/threat-intel/indicators/{indicator_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_indicator(
    indicator_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("alerts:write")),
    db: AsyncSession = Depends(get_db),
) -> None:
    ind = (
        await db.execute(
            select(ThreatIndicator).where(ThreatIndicator.id == indicator_id)
        )
    ).scalar_one_or_none()
    if ind is None:
        raise NotFoundError("Indicator not found")
    if (
        ind.organization_id is None and ctx.role_name != "super_admin"
    ) or (
        ind.organization_id is not None
        and ctx.role_name != "super_admin"
        and ind.organization_id != ctx.organization.id
    ):
        raise AuthorizationError("Cannot delete indicator outside tenant scope")
    await db.delete(ind)
    await db.commit()


@router.post("/threat-intel/stix/import")
async def import_stix(
    payload: STIXImportRequest,
    ctx: AuthContext = Depends(require_permissions("alerts:write")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    return await import_stix_bundle(
        db,
        organization_id=ctx.organization.id,
        bundle=payload.bundle,
        source_name=payload.source_name,
    )


@router.get("/network/threats")
async def get_network_threats(
    window_hours: int = Query(default=24, ge=1, le=168),
    ctx: AuthContext = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    return await analyze_network_threats(
        db, organization_id=ctx.organization.id, window_hours=window_hours
    )


@router.get("/mitre/coverage")
async def mitre_coverage(
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    return await get_mitre_coverage(db, organization_id=ctx.organization.id)
