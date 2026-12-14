"""Agent heartbeat ingestion, telemetry batch ingestion, and SOC event search routes."""

import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AgentContext,
    AuthContext,
    get_current_agent,
    require_permissions,
    resolve_tenant_scope,
)
from app.db.session import get_db
from app.models.telemetry import SecurityEvent
from app.schemas.endpoint import HeartbeatOut, HeartbeatRequest
from app.schemas.telemetry import (
    EventBatchIn,
    EventBatchResultOut,
    SecurityEventOut,
)
from app.services.endpoint_service import ingest_event_batch, record_heartbeat
from app.services.scoring_service import process_events_background

router = APIRouter(tags=["Telemetry"])


@router.post(
    "/heartbeats",
    response_model=HeartbeatOut,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    agent: AgentContext = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
) -> HeartbeatOut:
    """Accept a periodic system health heartbeat from an authenticated agent."""
    hb = await record_heartbeat(
        db,
        endpoint=agent.endpoint,
        payload=payload,
        remote_ip=request.client.host if request.client else None,
    )
    return HeartbeatOut.model_validate(hb)


@router.post(
    "/events",
    response_model=EventBatchResultOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_events(
    batch: EventBatchIn,
    background_tasks: BackgroundTasks,
    agent: AgentContext = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
) -> EventBatchResultOut:
    """Ingest a batch of process, network, file, or security events asynchronously."""
    accepted, duplicates_skipped, accepted_ids = await ingest_event_batch(
        db,
        endpoint=agent.endpoint,
        batch=batch,
    )
    if accepted_ids:
        background_tasks.add_task(
            process_events_background, agent.endpoint.id, accepted_ids
        )
    return EventBatchResultOut(
        accepted=accepted,
        duplicates_skipped=duplicates_skipped,
    )


@router.get("/events", response_model=list[SecurityEventOut])
async def list_events(
    organization_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    event_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("events:read")),
    db: AsyncSession = Depends(get_db),
) -> list[SecurityEventOut]:
    """Query ingested security events within tenant boundaries."""
    stmt = (
        select(SecurityEvent)
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(SecurityEvent.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(SecurityEvent.organization_id == target_org)

    if endpoint_id is not None:
        stmt = stmt.where(SecurityEvent.endpoint_id == endpoint_id)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)

    rows = (await db.execute(stmt)).scalars().all()
    return [SecurityEventOut.model_validate(r) for r in rows]
