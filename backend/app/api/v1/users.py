"""User management endpoints with strict RBAC and tenant isolation."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions, resolve_tenant_scope
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.core.security import hash_password
from app.db.session import get_db
from app.models.rbac import Role
from app.models.user import User
from app.schemas.user import UserCreate, UserOut, UserUpdate
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/users", tags=["Users"])


def _to_user_out(user: User, role_name: str) -> UserOut:
    return UserOut(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        full_name=user.full_name,
        role=role_name,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


@router.get("", response_model=list[UserOut])
async def list_users(
    organization_id: uuid.UUID | None = Query(default=None),
    ctx: AuthContext = Depends(require_permissions("users:read")),
    db: AsyncSession = Depends(get_db),
) -> list[UserOut]:
    """List users scoped to the caller's tenant (or specified org for super_admin)."""
    stmt = (
        select(User, Role.name)
        .join(Role, User.role_id == Role.id)
        .order_by(User.created_at.desc())
    )
    if ctx.role_name == "super_admin":
        if organization_id is not None:
            stmt = stmt.where(User.organization_id == organization_id)
    else:
        target_org = resolve_tenant_scope(ctx, organization_id)
        stmt = stmt.where(User.organization_id == target_org)

    rows = (await db.execute(stmt)).all()
    return [_to_user_out(user, role_name) for user, role_name in rows]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("users:write")),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    """Create a user inside the caller's tenant (or chosen tenant for super_admin)."""
    target_org_id = resolve_tenant_scope(ctx, payload.organization_id)

    if payload.role == "super_admin" and ctx.role_name != "super_admin":
        raise AuthorizationError("Only super administrators can assign super_admin role")

    email = payload.email.strip().lower()
    if (await db.execute(select(User).where(User.email == email))).scalar_one_or_none():
        raise ConflictError("User email already exists")

    role = (await db.execute(select(Role).where(Role.name == payload.role))).scalar_one_or_none()
    if role is None:
        raise NotFoundError("Specified role not found")

    user = User(
        organization_id=target_org_id,
        role_id=role.id,
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    db.add(user)
    await db.flush()

    await record_audit_event(
        db,
        action="user.created",
        resource_type="user",
        resource_id=str(user.id),
        organization_id=target_org_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details={"created_email": user.email, "role": role.name},
    )
    await db.commit()
    await db.refresh(user)
    return _to_user_out(user, role.name)


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permissions("users:write")),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    """Update a user's name, role, or activation state within tenant boundaries."""
    row = (
        await db.execute(
            select(User, Role.name).join(Role, User.role_id == Role.id).where(User.id == user_id)
        )
    ).one_or_none()
    if row is None:
        raise NotFoundError("User not found")

    user, current_role_name = row
    if ctx.role_name != "super_admin" and user.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant user modification denied")

    if payload.role is not None:
        if payload.role == "super_admin" and ctx.role_name != "super_admin":
            raise AuthorizationError("Only super administrators can assign super_admin role")
        new_role = (
            await db.execute(select(Role).where(Role.name == payload.role))
        ).scalar_one()
        user.role_id = new_role.id
        current_role_name = new_role.name

    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.is_active is not None:
        if user.id == ctx.user.id and not payload.is_active:
            raise AuthorizationError("Administrators cannot deactivate their own account")
        user.is_active = payload.is_active

    await record_audit_event(
        db,
        action="user.updated",
        resource_type="user",
        resource_id=str(user.id),
        organization_id=user.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(exclude_none=True),
    )
    await db.commit()
    await db.refresh(user)
    return _to_user_out(user, current_role_name)
