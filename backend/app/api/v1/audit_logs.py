"""Audit trail query endpoints."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.db.session import get_db
from app.models.audit import AuditLog
from app.schemas.audit import AuditLogOut

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=list[AuditLogOut])
async def list_audit_logs(
    organization_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("audit:read")),
    db: AsyncSession = Depends(get_db),
) -> list[AuditLogOut]:
    """Retrieve immutable audit log events scoped by tenant."""
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(AuditLog.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(AuditLog.organization_id == target_org)

    rows = (await db.execute(stmt)).scalars().all()
    return [AuditLogOut.model_validate(row) for row in rows]
