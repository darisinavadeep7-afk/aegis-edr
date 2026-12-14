"""Response orchestration and agent containment execution routes."""

from datetime import datetime
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AgentContext,
    AuthContext,
    get_current_agent,
    require_permissions,
    resolve_tenant_scope,
)
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.endpoint import Endpoint
from app.models.organization import Organization
from app.models.response import ResponseAction
from app.services.response_service import (
    approve_response_action,
    cancel_response_action,
    get_pending_actions_for_agent,
    record_agent_action_result,
    request_response_action,
)

router = APIRouter(prefix="/response", tags=["Response Orchestration"])

ActionType = Literal[
    "terminate_process",
    "quarantine_file",
    "isolate_endpoint",
    "unisolate_endpoint",
    "block_network_destination",
    "disable_agent_credential",
    "collect_forensic_telemetry",
]


class ResponseActionCreate(BaseModel):
    endpoint_id: uuid.UUID
    action_type: ActionType
    parameters: dict = Field(default_factory=dict)
    incident_id: uuid.UUID | None = None
    timeout_seconds: int = Field(default=60, ge=5, le=600)


class ResponseActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    endpoint_id: uuid.UUID
    incident_id: uuid.UUID | None
    requested_by_user_id: uuid.UUID
    approved_by_user_id: uuid.UUID | None
    action_type: str
    parameters: dict
    status: str
    timeout_seconds: int
    result_output: str | None
    executed_at: datetime | None
    created_at: datetime


class AgentActionResultIn(BaseModel):
    succeeded: bool
    result_output: str = Field(max_length=4000)


@router.get("/agent/pending", response_model=list[ResponseActionOut])
async def agent_poll_pending(
    agent: AgentContext = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
) -> list[ResponseActionOut]:
    """Authenticated agent endpoint to fetch approved containment tasks."""
    rows = await get_pending_actions_for_agent(db, endpoint_id=agent.endpoint.id)
    return [ResponseActionOut.model_validate(r) for r in rows]


@router.post("/agent/results/{action_id}", response_model=ResponseActionOut)
async def agent_report_result(
    action_id: uuid.UUID,
    payload: AgentActionResultIn,
    agent: AgentContext = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
) -> ResponseActionOut:
    """Authenticated agent endpoint to report execution outcome."""
    action = await record_agent_action_result(
        db,
        endpoint_id=agent.endpoint.id,
        action_id=action_id,
        succeeded=payload.succeeded,
        result_output=payload.result_output,
    )
    return ResponseActionOut.model_validate(action)


@router.get("/actions", response_model=list[ResponseActionOut])
async def list_actions(
    organization_id: uuid.UUID | None = Query(default=None),
    endpoint_id: uuid.UUID | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> list[ResponseActionOut]:
    stmt = select(ResponseAction).order_by(ResponseAction.created_at.desc()).limit(100)
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(ResponseAction.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(ResponseAction.organization_id == target_org)

    if endpoint_id is not None:
        stmt = stmt.where(ResponseAction.endpoint_id == endpoint_id)
    if status_filter:
        stmt = stmt.where(ResponseAction.status == status_filter)

    rows = (await db.execute(stmt)).scalars().all()
    return [ResponseActionOut.model_validate(r) for r in rows]


@router.post(
    "/actions",
    response_model=ResponseActionOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_action(
    payload: ResponseActionCreate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("response:request")),
    db: AsyncSession = Depends(get_db),
) -> ResponseActionOut:
    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == payload.endpoint_id))
    ).scalar_one_or_none()
    if endpoint is None:
        raise NotFoundError("Endpoint not found")
    if ctx.role_name != "super_admin" and endpoint.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant response action denied")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == endpoint.organization_id)
        )
    ).scalar_one()

    action = await request_response_action(
        db,
        organization=org,
        endpoint=endpoint,
        action_type=payload.action_type,
        parameters=payload.parameters,
        incident_id=payload.incident_id,
        timeout_seconds=payload.timeout_seconds,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    return ResponseActionOut.model_validate(action)


@router.get("/actions/{action_id}", response_model=ResponseActionOut)
async def get_action(
    action_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("endpoints:read")),
    db: AsyncSession = Depends(get_db),
) -> ResponseActionOut:
    action = (
        await db.execute(select(ResponseAction).where(ResponseAction.id == action_id))
    ).scalar_one_or_none()
    if action is None:
        raise NotFoundError("Response action not found")
    if ctx.role_name != "super_admin" and action.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant response action access denied")
    return ResponseActionOut.model_validate(action)


@router.post("/actions/{action_id}/approve", response_model=ResponseActionOut)
async def approve_action(
    action_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("response:approve")),
    db: AsyncSession = Depends(get_db),
) -> ResponseActionOut:
    action = (
        await db.execute(select(ResponseAction).where(ResponseAction.id == action_id))
    ).scalar_one_or_none()
    if action is None:
        raise NotFoundError("Response action not found")
    if ctx.role_name != "super_admin" and action.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant response approval denied")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == action.organization_id)
        )
    ).scalar_one()
    updated = await approve_response_action(
        db,
        action=action,
        organization=org,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    return ResponseActionOut.model_validate(updated)


@router.post("/actions/{action_id}/cancel", response_model=ResponseActionOut)
async def cancel_action(
    action_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("response:request")),
    db: AsyncSession = Depends(get_db),
) -> ResponseActionOut:
    action = (
        await db.execute(select(ResponseAction).where(ResponseAction.id == action_id))
    ).scalar_one_or_none()
    if action is None:
        raise NotFoundError("Response action not found")
    if ctx.role_name != "super_admin" and action.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant response cancellation denied")

    updated = await cancel_response_action(
        db,
        action=action,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    return ResponseActionOut.model_validate(updated)
