"""Endpoint registration, inventory, health history, and credential revocation routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AgentContext,
    AuthContext,
    get_current_agent,
    get_enrollment_organization,
    require_permissions,
    resolve_tenant_scope,
)
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.endpoint import AgentCredential, Endpoint, EndpointHeartbeat
from app.models.organization import Organization
from app.models.telemetry import FileTelemetry, NetworkTelemetry, ProcessTelemetry
from app.schemas.common import MessageResponse
from app.schemas.endpoint import (
    AgentConfigOut,
    EndpointDetailOut,
    EndpointEnrollRequest,
    EndpointEnrollResponse,
    EndpointOut,
    HeartbeatOut,
)
from app.schemas.telemetry import (
    FileTelemetryOut,
    NetworkTelemetryOut,
    ProcessTelemetryOut,
)
from app.services.endpoint_service import (
    build_agent_config,
    enroll_endpoint,
    revoke_endpoint_credentials,
)

router = APIRouter(prefix="/endpoints", tags=["Endpoints"])


async def _get_authorized_endpoint(
    db: AsyncSession, ctx: AuthContext, endpoint_id: uuid.UUID
) -> Endpoint:
    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    ).scalar_one_or_none()
    if endpoint is None:
        raise NotFoundError("Endpoint not found")
    if ctx.role_name != "super_admin" and endpoint.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant endpoint access denied")
    return endpoint


@router.post(
    "/enroll",
    response_model=EndpointEnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
async def enroll(
    payload: EndpointEnrollRequest,
    request: Request,
    organization: Organization = Depends(get_enrollment_organization),
    db: AsyncSession = Depends(get_db),
) -> EndpointEnrollResponse:
    """Enroll a Windows or Linux endpoint using a tenant enrollment API key."""
    endpoint, cred, raw_secret = await enroll_endpoint(
        db,
        organization=organization,
        payload=payload,
        ip_address=request.client.host if request.client else None,
    )
    return EndpointEnrollResponse(
        endpoint_id=endpoint.id,
        organization_id=organization.id,
        credential_id=cred.id,
        agent_secret=raw_secret,
        config=build_agent_config(endpoint),
    )


@router.get("/agent/config", response_model=AgentConfigOut)
async def get_agent_config(
    agent: AgentContext = Depends(get_current_agent),
) -> AgentConfigOut:
    """Synchronize polling intervals and monitored directories for the authenticated agent."""
    return build_agent_config(agent.endpoint)


@router.get("", response_model=list[EndpointOut])
async def list_endpoints(
    organization_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[EndpointOut]:
    """List registered endpoints scoped to the caller's tenant."""
    stmt = (
        select(Endpoint)
        .order_by(Endpoint.last_heartbeat_at.desc(), Endpoint.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(Endpoint.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(Endpoint.organization_id == target_org)

    if status_filter:
        stmt = stmt.where(Endpoint.status == status_filter)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            Endpoint.hostname.ilike(pattern) | Endpoint.ip_address.ilike(pattern)
        )

    rows = (await db.execute(stmt)).scalars().all()
    return [EndpointOut.model_validate(row) for row in rows]


@router.get("/{endpoint_id}", response_model=EndpointDetailOut)
async def get_endpoint_detail(
    endpoint_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> EndpointDetailOut:
    """Retrieve endpoint metadata, latest heartbeat, and active credential count."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)

    latest_hb = (
        await db.execute(
            select(EndpointHeartbeat)
            .where(EndpointHeartbeat.endpoint_id == endpoint.id)
            .order_by(EndpointHeartbeat.recorded_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    active_creds = (
        await db.execute(
            select(func.count())
            .select_from(AgentCredential)
            .where(
                AgentCredential.endpoint_id == endpoint.id,
                AgentCredential.is_active.is_(True),
            )
        )
    ).scalar_one()

    data = EndpointOut.model_validate(endpoint).model_dump()
    data["latest_heartbeat"] = (
        HeartbeatOut.model_validate(latest_hb) if latest_hb else None
    )
    data["active_credentials_count"] = active_creds
    return EndpointDetailOut(**data)


@router.get("/{endpoint_id}/health", response_model=list[HeartbeatOut])
async def get_endpoint_health(
    endpoint_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[HeartbeatOut]:
    """Retrieve historical heartbeat metrics (CPU, memory, disk, users) for an endpoint."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)
    rows = (
        await db.execute(
            select(EndpointHeartbeat)
            .where(EndpointHeartbeat.endpoint_id == endpoint.id)
            .order_by(EndpointHeartbeat.recorded_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [HeartbeatOut.model_validate(r) for r in rows]


@router.get("/{endpoint_id}/processes", response_model=list[ProcessTelemetryOut])
async def get_endpoint_processes(
    endpoint_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[ProcessTelemetryOut]:
    """Retrieve recent process telemetry collected from an endpoint."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)
    rows = (
        await db.execute(
            select(ProcessTelemetry)
            .where(ProcessTelemetry.endpoint_id == endpoint.id)
            .order_by(ProcessTelemetry.recorded_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [ProcessTelemetryOut.model_validate(r) for r in rows]


@router.get("/{endpoint_id}/network", response_model=list[NetworkTelemetryOut])
async def get_endpoint_network(
    endpoint_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[NetworkTelemetryOut]:
    """Retrieve recent network connection telemetry from an endpoint."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)
    rows = (
        await db.execute(
            select(NetworkTelemetry)
            .where(NetworkTelemetry.endpoint_id == endpoint.id)
            .order_by(NetworkTelemetry.recorded_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [NetworkTelemetryOut.model_validate(r) for r in rows]


@router.get("/{endpoint_id}/files", response_model=list[FileTelemetryOut])
async def get_endpoint_files(
    endpoint_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[FileTelemetryOut]:
    """Retrieve recent file integrity telemetry from an endpoint."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)
    rows = (
        await db.execute(
            select(FileTelemetry)
            .where(FileTelemetry.endpoint_id == endpoint.id)
            .order_by(FileTelemetry.recorded_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [FileTelemetryOut.model_validate(r) for r in rows]


@router.post("/{endpoint_id}/revoke", response_model=MessageResponse)
async def revoke_endpoint(
    endpoint_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("endpoints:write")),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke all active credentials for an endpoint."""
    endpoint = await _get_authorized_endpoint(db, ctx, endpoint_id)
    revoked_count = await revoke_endpoint_credentials(
        db,
        endpoint=endpoint,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    return MessageResponse(message=f"Revoked {revoked_count} active agent credential(s)")
