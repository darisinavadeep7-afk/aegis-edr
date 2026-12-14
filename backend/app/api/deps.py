"""Authentication, RBAC, and tenant isolation dependencies."""

from dataclasses import dataclass
from datetime import UTC, datetime
import uuid

from fastapi import Depends, Header
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import decode_token, hash_token
from app.db.session import get_db
from app.models.endpoint import AgentCredential, Endpoint
from app.models.organization import Organization
from app.models.rbac import Permission, Role, RolePermission
from app.models.user import APIKey, User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class AuthContext:
    user: User
    organization: Organization
    role_name: str
    permissions: set[str]
    session_id: uuid.UUID


async def get_current_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    """Validate Bearer JWT access token and build authenticated tenant context."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication credentials required")

    try:
        payload = decode_token(credentials.credentials, expected_type="access")
        user_id = uuid.UUID(payload["sub"])
        session_id = uuid.UUID(payload["sid"])
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise AuthenticationError("Invalid or expired access token") from exc

    session = (
        await db.execute(select(UserSession).where(UserSession.id == session_id))
    ).scalar_one_or_none()
    if session is None or session.revoked_at is not None:
        raise AuthenticationError("Session has been revoked")

    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise AuthenticationError("User account inactive or missing")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == user.organization_id)
        )
    ).scalar_one_or_none()
    if org is None or not org.is_active:
        raise AuthorizationError("Organization is disabled")

    role = (await db.execute(select(Role).where(Role.id == user.role_id))).scalar_one()
    perm_rows = (
        await db.execute(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == role.id)
        )
    ).scalars().all()

    return AuthContext(
        user=user,
        organization=org,
        role_name=role.name,
        permissions=set(perm_rows),
        session_id=session_id,
    )


def require_permissions(*required: str):
    """Dependency factory enforcing RBAC permission codes."""

    async def _checker(ctx: AuthContext = Depends(get_current_context)) -> AuthContext:
        if ctx.role_name == "super_admin":
            return ctx
        missing = [code for code in required if code not in ctx.permissions]
        if missing:
            raise AuthorizationError(
                f"Missing required permission(s): {', '.join(missing)}"
            )
        return ctx

    return _checker


def require_super_admin(ctx: AuthContext = Depends(get_current_context)) -> AuthContext:
    """Restrict access strictly to platform super administrators."""
    if ctx.role_name != "super_admin":
        raise AuthorizationError("Super administrator privileges required")
    return ctx


def resolve_tenant_scope(
    ctx: AuthContext, requested_organization_id: uuid.UUID | None
) -> uuid.UUID:
    """Enforce tenant isolation: non-super-admins can never query outside their org."""
    if requested_organization_id is None:
        return ctx.organization.id
    if ctx.role_name != "super_admin" and requested_organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant access denied")
    return requested_organization_id


@dataclass
class AgentContext:
    endpoint: Endpoint
    organization: Organization
    credential: AgentCredential


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


async def get_enrollment_organization(
    x_enrollment_key: str | None = Header(default=None, alias="X-Enrollment-Key"),
    db: AsyncSession = Depends(get_db),
) -> Organization:
    """Authenticate an endpoint enrollment request using a tenant-scoped API key."""
    if not x_enrollment_key:
        raise AuthenticationError("X-Enrollment-Key header is required")

    key_hash = hash_token(x_enrollment_key.strip())
    api_key = (
        await db.execute(select(APIKey).where(APIKey.key_hash == key_hash))
    ).scalar_one_or_none()

    if api_key is None or not api_key.is_active or api_key.scope != "agent_enrollment":
        raise AuthenticationError("Invalid or inactive enrollment API key")

    if api_key.expires_at is not None and _ensure_utc(api_key.expires_at) < datetime.now(UTC):
        raise AuthenticationError("Enrollment API key has expired")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == api_key.organization_id)
        )
    ).scalar_one_or_none()
    if org is None or not org.is_active:
        raise AuthorizationError("Organization is disabled")

    api_key.last_used_at = datetime.now(UTC)
    await db.flush()
    return org


async def get_current_agent(
    x_agent_id: str | None = Header(default=None, alias="X-Agent-Id"),
    x_agent_secret: str | None = Header(default=None, alias="X-Agent-Secret"),
    x_request_timestamp: str | None = Header(default=None, alias="X-Request-Timestamp"),
    db: AsyncSession = Depends(get_db),
) -> AgentContext:
    """Authenticate an enrolled endpoint agent via per-device credentials."""
    if not x_agent_id or not x_agent_secret:
        raise AuthenticationError("Agent credentials (X-Agent-Id, X-Agent-Secret) required")

    try:
        endpoint_id = uuid.UUID(x_agent_id.strip())
    except ValueError as exc:
        raise AuthenticationError("Malformed X-Agent-Id") from exc

    if x_request_timestamp is not None:
        try:
            req_ts = int(x_request_timestamp)
        except ValueError as exc:
            raise AuthenticationError("Invalid X-Request-Timestamp") from exc
        now_ts = int(datetime.now(UTC).timestamp())
        if abs(now_ts - req_ts) > 300:
            raise AuthenticationError("Request timestamp outside allowed 300s replay window")

    secret_hash = hash_token(x_agent_secret.strip())
    credential = (
        await db.execute(
            select(AgentCredential).where(
                AgentCredential.endpoint_id == endpoint_id,
                AgentCredential.secret_hash == secret_hash,
            )
        )
    ).scalar_one_or_none()

    if credential is None or not credential.is_active or credential.revoked_at is not None:
        raise AuthenticationError("Invalid or revoked agent credential")

    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    ).scalar_one_or_none()
    if endpoint is None:
        raise AuthenticationError("Endpoint not found")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == endpoint.organization_id)
        )
    ).scalar_one_or_none()
    if org is None or not org.is_active:
        raise AuthorizationError("Organization is disabled")

    return AgentContext(endpoint=endpoint, organization=org, credential=credential)
