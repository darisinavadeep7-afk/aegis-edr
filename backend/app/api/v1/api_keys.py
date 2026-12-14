"""Tenant-scoped API key management (for agent enrollment and SIEM read access)."""

from datetime import UTC, datetime, timedelta
import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions
from app.core.exceptions import AuthorizationError, NotFoundError
from app.core.security import generate_opaque_token, hash_token
from app.db.session import get_db
from app.models.user import APIKey
from app.schemas.common import MessageResponse
from app.schemas.user import APIKeyCreate, APIKeyCreatedOut, APIKeyOut
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/api-keys", tags=["API Keys"])


@router.get("", response_model=list[APIKeyOut])
async def list_api_keys(
    ctx: AuthContext = Depends(require_permissions("apikeys:manage")),
    db: AsyncSession = Depends(get_db),
) -> list[APIKeyOut]:
    """List API keys belonging to the caller's organization."""
    stmt = (
        select(APIKey)
        .where(APIKey.organization_id == ctx.organization.id)
        .order_by(APIKey.created_at.desc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [APIKeyOut.model_validate(row) for row in rows]


@router.post("", response_model=APIKeyCreatedOut, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: APIKeyCreate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("apikeys:manage")),
    db: AsyncSession = Depends(get_db),
) -> APIKeyCreatedOut:
    """Issue a new tenant-scoped API key; raw secret is returned once."""
    raw_secret = f"aegis_{generate_opaque_token(24)}"
    prefix = raw_secret[:14]
    expires_at = (
        datetime.now(UTC) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )

    api_key = APIKey(
        organization_id=ctx.organization.id,
        created_by_user_id=ctx.user.id,
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=hash_token(raw_secret),
        scope=payload.scope,
        is_active=True,
        expires_at=expires_at,
    )
    db.add(api_key)
    await db.flush()

    await record_audit_event(
        db,
        action="apikey.created",
        resource_type="api_key",
        resource_id=str(api_key.id),
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details={"name": api_key.name, "scope": api_key.scope},
    )
    await db.commit()
    await db.refresh(api_key)

    out = APIKeyOut.model_validate(api_key).model_dump()
    out["raw_key"] = raw_secret
    return APIKeyCreatedOut(**out)


@router.delete("/{key_id}", response_model=MessageResponse)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("apikeys:manage")),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke an organization API key."""
    api_key = (
        await db.execute(select(APIKey).where(APIKey.id == key_id))
    ).scalar_one_or_none()
    if api_key is None:
        raise NotFoundError("API key not found")
    if ctx.role_name != "super_admin" and api_key.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant API key modification denied")

    api_key.is_active = False
    await record_audit_event(
        db,
        action="apikey.revoked",
        resource_type="api_key",
        resource_id=str(api_key.id),
        organization_id=api_key.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return MessageResponse(message="API key revoked")
