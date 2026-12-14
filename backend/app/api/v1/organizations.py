"""Organization (tenant) management endpoints."""

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AuthContext,
    get_current_context,
    require_permissions,
    require_super_admin,
)
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.db.session import get_db
from app.models.organization import Organization
from app.schemas.organization import (
    OrganizationCreate,
    OrganizationOut,
    OrganizationUpdate,
)
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/organizations", tags=["Organizations"])


@router.get("", response_model=list[OrganizationOut])
async def list_organizations(
    ctx: AuthContext = Depends(require_permissions("org:read")),
    db: AsyncSession = Depends(get_db),
) -> list[OrganizationOut]:
    """List all organizations (super_admin) or current tenant organization."""
    stmt = select(Organization).order_by(Organization.created_at.desc())
    if ctx.role_name != "super_admin":
        stmt = stmt.where(Organization.id == ctx.organization.id)
    rows = (await db.execute(stmt)).scalars().all()
    return [OrganizationOut.model_validate(row) for row in rows]


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreate,
    request: Request,
    ctx: AuthContext = Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
) -> OrganizationOut:
    """Create a new tenant organization (super_admin only)."""
    slug = payload.slug.strip().lower()
    existing = (
        await db.execute(select(Organization).where(Organization.slug == slug))
    ).scalar_one_or_none()
    if existing:
        raise ConflictError("Organization slug already exists")

    org = Organization(
        name=payload.name.strip(),
        slug=slug,
        max_endpoints=payload.max_endpoints,
        retention_days=payload.retention_days,
        response_policy_mode=payload.response_policy_mode,
    )
    db.add(org)
    await db.flush()

    await record_audit_event(
        db,
        action="organization.created",
        resource_type="organization",
        resource_id=str(org.id),
        organization_id=org.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details={"slug": org.slug},
    )
    await db.commit()
    await db.refresh(org)
    return OrganizationOut.model_validate(org)


@router.get("/{organization_id}", response_model=OrganizationOut)
async def get_organization(
    organization_id: uuid.UUID,
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> OrganizationOut:
    """Fetch a single organization enforcing tenant boundaries."""
    if ctx.role_name != "super_admin" and organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant access denied")
    org = (
        await db.execute(
            select(Organization).where(Organization.id == organization_id)
        )
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError("Organization not found")
    return OrganizationOut.model_validate(org)


@router.patch("/{organization_id}", response_model=OrganizationOut)
async def update_organization(
    organization_id: uuid.UUID,
    payload: OrganizationUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("org:update")),
    db: AsyncSession = Depends(get_db),
) -> OrganizationOut:
    """Update organization configuration within tenant boundaries."""
    if ctx.role_name != "super_admin" and organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant access denied")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == organization_id)
        )
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError("Organization not found")

    if payload.name is not None:
        org.name = payload.name.strip()
    if payload.response_policy_mode is not None:
        org.response_policy_mode = payload.response_policy_mode
    if payload.retention_days is not None:
        org.retention_days = payload.retention_days

    # Only super_admin may alter max_endpoints or deactivate an organization
    if ctx.role_name == "super_admin":
        if payload.is_active is not None:
            org.is_active = payload.is_active
        if payload.max_endpoints is not None:
            org.max_endpoints = payload.max_endpoints

    await record_audit_event(
        db,
        action="organization.updated",
        resource_type="organization",
        resource_id=str(org.id),
        organization_id=org.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    await db.refresh(org)
    return OrganizationOut.model_validate(org)
