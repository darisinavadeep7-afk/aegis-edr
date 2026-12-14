"""Detection results and detection rule management routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.detection import DetectionResult, DetectionRule
from app.schemas.detection import (
    DetectionResultOut,
    DetectionRuleOut,
    DetectionRuleUpdate,
)
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["Detections"])


@router.get("/detections", response_model=list[DetectionResultOut])
async def list_detections(
    organization_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    min_score: int | None = Query(default=None, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> list[DetectionResultOut]:
    """List threat detections with optional severity, category, and score filters."""
    stmt = (
        select(DetectionResult)
        .order_by(DetectionResult.last_seen_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(DetectionResult.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(DetectionResult.organization_id == target_org)

    if endpoint_id is not None:
        stmt = stmt.where(DetectionResult.endpoint_id == endpoint_id)
    if severity:
        stmt = stmt.where(DetectionResult.severity == severity)
    if category:
        stmt = stmt.where(DetectionResult.category == category)
    if min_score is not None:
        stmt = stmt.where(DetectionResult.risk_score >= min_score)

    rows = (await db.execute(stmt)).scalars().all()
    return [DetectionResultOut.model_validate(r) for r in rows]


@router.get("/detections/{detection_id}", response_model=DetectionResultOut)
async def get_detection(
    detection_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> DetectionResultOut:
    """Retrieve a single detection result with full explainable evidence."""
    det = (
        await db.execute(
            select(DetectionResult).where(DetectionResult.id == detection_id)
        )
    ).scalar_one_or_none()
    if det is None:
        raise NotFoundError("Detection not found")
    if ctx.role_name != "super_admin" and det.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant detection access denied")
    return DetectionResultOut.model_validate(det)


@router.get("/rules", response_model=list[DetectionRuleOut])
async def list_rules(
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> list[DetectionRuleOut]:
    """List global and tenant-specific detection rules."""
    rows = (
        await db.execute(
            select(DetectionRule)
            .where(
                (DetectionRule.organization_id.is_(None))
                | (DetectionRule.organization_id == ctx.organization.id)
            )
            .order_by(DetectionRule.severity.desc(), DetectionRule.name.asc())
        )
    ).scalars().all()
    return [DetectionRuleOut.model_validate(r) for r in rows]


@router.patch("/rules/{rule_id}", response_model=DetectionRuleOut)
async def update_rule(
    rule_id: uuid.UUID,
    payload: DetectionRuleUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("alerts:write")),
    db: AsyncSession = Depends(get_db),
) -> DetectionRuleOut:
    """Enable/disable or tune severity of a detection rule."""
    rule = (
        await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    ).scalar_one_or_none()
    if rule is None:
        raise NotFoundError("Detection rule not found")
    if (
        rule.organization_id is None
        and ctx.role_name != "super_admin"
    ):
        raise AuthorizationError("Only super administrators can modify global detection rules")
    if (
        rule.organization_id is not None
        and ctx.role_name != "super_admin"
        and rule.organization_id != ctx.organization.id
    ):
        raise AuthorizationError("Cross-tenant rule modification denied")

    if payload.is_enabled is not None:
        rule.is_enabled = payload.is_enabled
    if payload.severity is not None:
        rule.severity = payload.severity

    await record_audit_event(
        db,
        action="detection_rule.updated",
        resource_type="detection_rule",
        resource_id=str(rule.id),
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    await db.refresh(rule)
    return DetectionRuleOut.model_validate(rule)
