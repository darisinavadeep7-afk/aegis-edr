"""Threat hunting query endpoints powered by OpenSearch or database search."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.db.session import get_db
from app.services.search_service import hunt_security_events

router = APIRouter(prefix="/hunting", tags=["Threat Hunting"])


@router.get("/search")
async def search_telemetry(
    q: str | None = Query(default=None, max_length=256),
    event_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    organization_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Search across telemetry events, command lines, paths, IPs, and hashes."""
    target_org = resolve_tenant_scope(ctx, organization_id)
    return await hunt_security_events(
        db,
        organization_id=target_org,
        query=q,
        event_type=event_type,
        severity=severity,
        endpoint_id=endpoint_id,
        limit=limit,
        offset=offset,
    )
