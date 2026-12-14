"""Tenant-scoped external threat intel, webhook, and LLM integration configuration routes."""

from datetime import datetime
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.reporting import Integration
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/integrations", tags=["Integrations"])

ProviderType = Literal[
    "hash_reputation",
    "ip_reputation",
    "stix_taxii",
    "siem_webhook",
    "llm_assistant",
]


class IntegrationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    provider_type: ProviderType
    is_enabled: bool = False
    api_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=512)


class IntegrationUpdate(BaseModel):
    is_enabled: bool | None = None
    api_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=512)


class IntegrationOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    provider_type: str
    is_enabled: bool
    api_url: str | None
    has_api_key: bool
    created_at: datetime


def _mask_integration(row: Integration) -> IntegrationOut:
    cfg = row.config_json or {}
    return IntegrationOut(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        provider_type=row.provider_type,
        is_enabled=row.is_enabled,
        api_url=cfg.get("api_url"),
        has_api_key=bool(cfg.get("api_key")),
        created_at=row.created_at,
    )


@router.get("", response_model=list[IntegrationOut])
async def list_integrations(
    ctx: AuthContext = Depends(require_permissions("org:read")),
    db: AsyncSession = Depends(get_db),
) -> list[IntegrationOut]:
    rows = (
        await db.execute(
            select(Integration)
            .where(Integration.organization_id == ctx.organization.id)
            .order_by(Integration.created_at.desc())
        )
    ).scalars().all()
    return [_mask_integration(r) for r in rows]


@router.post("", response_model=IntegrationOut, status_code=status.HTTP_201_CREATED)
async def create_integration(
    payload: IntegrationCreate,
    ctx: AuthContext = Depends(require_permissions("org:update")),
    db: AsyncSession = Depends(get_db),
) -> IntegrationOut:
    cfg = {}
    if payload.api_url:
        cfg["api_url"] = payload.api_url.strip()
    if payload.api_key:
        cfg["api_key"] = payload.api_key.strip()

    row = Integration(
        organization_id=ctx.organization.id,
        name=payload.name.strip(),
        provider_type=payload.provider_type,
        is_enabled=payload.is_enabled,
        config_json=cfg,
    )
    db.add(row)
    await db.flush()
    await record_audit_event(
        db,
        action="integration.created",
        resource_type="integration",
        resource_id=str(row.id),
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        details={"provider_type": payload.provider_type, "is_enabled": payload.is_enabled},
    )
    await db.commit()
    await db.refresh(row)
    return _mask_integration(row)


@router.patch("/{integration_id}", response_model=IntegrationOut)
async def update_integration(
    integration_id: uuid.UUID,
    payload: IntegrationUpdate,
    ctx: AuthContext = Depends(require_permissions("org:update")),
    db: AsyncSession = Depends(get_db),
) -> IntegrationOut:
    row = (
        await db.execute(select(Integration).where(Integration.id == integration_id))
    ).scalar_one_or_none()
    if row is None:
        raise NotFoundError("Integration not found")
    if ctx.role_name != "super_admin" and row.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant integration modification denied")

    if payload.is_enabled is not None:
        row.is_enabled = payload.is_enabled
    cfg = dict(row.config_json or {})
    if payload.api_url is not None:
        cfg["api_url"] = payload.api_url.strip()
    if payload.api_key is not None:
        cfg["api_key"] = payload.api_key.strip()
    row.config_json = cfg

    await db.commit()
    await db.refresh(row)
    return _mask_integration(row)


@router.delete("/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_integration(
    integration_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("org:update")),
    db: AsyncSession = Depends(get_db),
) -> None:
    row = (
        await db.execute(select(Integration).where(Integration.id == integration_id))
    ).scalar_one_or_none()
    if row is None:
        raise NotFoundError("Integration not found")
    if ctx.role_name != "super_admin" and row.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant integration deletion denied")
    await db.delete(row)
    await db.commit()
