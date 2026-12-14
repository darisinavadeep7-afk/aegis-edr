"""Alert management and triage routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.incident import Alert
from app.schemas.detection import AlertOut, AlertUpdate
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=list[AlertOut])
async def list_alerts(
    organization_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("alerts:read")),
    db: AsyncSession = Depends(get_db),
) -> list[AlertOut]:
    """List alerts scoped to the caller's tenant."""
    stmt = (
        select(Alert)
        .order_by(Alert.risk_score.desc(), Alert.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(Alert.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(Alert.organization_id == target_org)

    if endpoint_id is not None:
        stmt = stmt.where(Alert.endpoint_id == endpoint_id)
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter)
    if severity:
        stmt = stmt.where(Alert.severity == severity)

    rows = (await db.execute(stmt)).scalars().all()
    return [AlertOut.model_validate(r) for r in rows]


@router.patch("/{alert_id}", response_model=AlertOut)
async def update_alert_status(
    alert_id: uuid.UUID,
    payload: AlertUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("alerts:write")),
    db: AsyncSession = Depends(get_db),
) -> AlertOut:
    """Triage an alert (open, acknowledged, investigating, resolved, false_positive)."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if alert is None:
        raise NotFoundError("Alert not found")
    if ctx.role_name != "super_admin" and alert.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant alert modification denied")

    old_status = alert.status
    alert.status = payload.status
    await record_audit_event(
        db,
        action="alert.triaged",
        resource_type="alert",
        resource_id=str(alert.id),
        organization_id=alert.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details={"previous_status": old_status, "new_status": payload.status},
    )
    await db.commit()
    await db.refresh(alert)
    return AlertOut.model_validate(alert)
