"""Authentication, JWT session rotation, MFA, and password reset service."""

from datetime import UTC, datetime, timedelta
import uuid

import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError, ConflictError
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_opaque_token,
    generate_totp_secret,
    get_totp_provisioning_uri,
    hash_password,
    hash_token,
    verify_password,
    verify_totp_code,
)
from app.models.organization import Organization
from app.models.rbac import Role
from app.models.user import PasswordResetToken, User, UserSession
from app.services.audit_service import record_audit_event


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive SQLite datetimes to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


async def authenticate_user(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    mfa_code: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict:
    """Authenticate user credentials, verify MFA if enabled, and create a token session."""
    normalized_email = email.strip().lower()
    stmt = select(User).where(User.email == normalized_email)
    user = (await db.execute(stmt)).scalar_one_or_none()

    if user is None or not verify_password(password, user.password_hash):
        await record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="user",
            actor_email=normalized_email,
            ip_address=ip_address,
            outcome="failure",
            details={"reason": "invalid_credentials"},
        )
        await db.commit()
        raise AuthenticationError("Invalid email or password")

    if not user.is_active:
        await record_audit_event(
            db,
            action="auth.login.blocked",
            resource_type="user",
            resource_id=str(user.id),
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            ip_address=ip_address,
            outcome="failure",
            details={"reason": "user_inactive"},
        )
        await db.commit()
        raise AuthorizationError("User account is disabled")

    org = (
        await db.execute(
            select(Organization).where(Organization.id == user.organization_id)
        )
    ).scalar_one_or_none()
    if org is None or not org.is_active:
        raise AuthorizationError("Organization is disabled")

    if user.mfa_enabled:
        if not mfa_code:
            raise AuthenticationError("MFA verification code required")
        if not user.mfa_secret or not verify_totp_code(user.mfa_secret, mfa_code):
            await record_audit_event(
                db,
                action="auth.mfa.failed",
                resource_type="user",
                resource_id=str(user.id),
                organization_id=user.organization_id,
                actor_user_id=user.id,
                actor_email=user.email,
                ip_address=ip_address,
                outcome="failure",
            )
            await db.commit()
            raise AuthenticationError("Invalid MFA verification code")

    role = (await db.execute(select(Role).where(Role.id == user.role_id))).scalar_one()

    session_id = uuid.uuid4()
    token_family = uuid.uuid4().hex
    refresh_token, refresh_exp = create_refresh_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        session_id=str(session_id),
        token_family=token_family,
    )
    access_token = create_access_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        role=role.name,
        session_id=str(session_id),
    )

    session = UserSession(
        id=session_id,
        user_id=user.id,
        organization_id=user.organization_id,
        token_family=token_family,
        refresh_token_hash=hash_token(refresh_token),
        ip_address=ip_address,
        user_agent=user_agent[:512] if user_agent else None,
        expires_at=refresh_exp,
    )
    db.add(session)
    user.last_login_at = datetime.now(UTC)

    await record_audit_event(
        db,
        action="auth.login.success",
        resource_type="user_session",
        resource_id=str(session_id),
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        ip_address=ip_address,
        outcome="success",
    )
    await db.commit()

    settings = get_settings()
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": settings.access_token_expire_minutes * 60,
        "user": user,
        "role_name": role.name,
        "organization_name": org.name,
    }


async def refresh_session_tokens(
    db: AsyncSession,
    *,
    refresh_token: str,
    ip_address: str | None = None,
) -> dict:
    """Validate and rotate a refresh token; revoke family on reuse detection."""
    try:
        payload = decode_token(refresh_token, expected_type="refresh")
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired refresh token") from exc

    session_id = uuid.UUID(payload["sid"])
    token_hash = hash_token(refresh_token)
    session = (
        await db.execute(select(UserSession).where(UserSession.id == session_id))
    ).scalar_one_or_none()

    if session is None or session.revoked_at is not None:
        raise AuthenticationError("Session is no longer active")

    if _ensure_utc(session.expires_at) < datetime.now(UTC):
        raise AuthenticationError("Refresh token expired")

    if session.refresh_token_hash != token_hash:
        # Refresh token reuse detected — revoke entire session immediately
        session.revoked_at = datetime.now(UTC)
        await record_audit_event(
            db,
            action="auth.refresh.reuse_detected",
            resource_type="user_session",
            resource_id=str(session.id),
            organization_id=session.organization_id,
            actor_user_id=session.user_id,
            ip_address=ip_address,
            outcome="failure",
        )
        await db.commit()
        raise AuthenticationError("Refresh token reuse detected; session revoked")

    user = (await db.execute(select(User).where(User.id == session.user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise AuthenticationError("User account unavailable")

    role = (await db.execute(select(Role).where(Role.id == user.role_id))).scalar_one()
    org = (
        await db.execute(
            select(Organization).where(Organization.id == user.organization_id)
        )
    ).scalar_one()

    new_refresh, new_exp = create_refresh_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        session_id=str(session.id),
        token_family=session.token_family,
    )
    new_access = create_access_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        role=role.name,
        session_id=str(session.id),
    )

    session.refresh_token_hash = hash_token(new_refresh)
    session.expires_at = new_exp
    await db.commit()

    settings = get_settings()
    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer",
        "expires_in": settings.access_token_expire_minutes * 60,
        "user": user,
        "role_name": role.name,
        "organization_name": org.name,
    }


async def logout_session(
    db: AsyncSession,
    *,
    session_id: uuid.UUID,
    user: User,
    ip_address: str | None = None,
) -> None:
    """Revoke the user's active session."""
    session = (
        await db.execute(
            select(UserSession).where(
                UserSession.id == session_id,
                UserSession.user_id == user.id,
            )
        )
    ).scalar_one_or_none()
    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(UTC)
        await record_audit_event(
            db,
            action="auth.logout",
            resource_type="user_session",
            resource_id=str(session.id),
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            ip_address=ip_address,
        )
        await db.commit()


async def setup_mfa_for_user(db: AsyncSession, user: User) -> tuple[str, str]:
    """Generate a new TOTP secret (not enabled until verified)."""
    secret = generate_totp_secret()
    user.mfa_secret = secret
    await db.commit()
    uri = get_totp_provisioning_uri(secret, user.email)
    return secret, uri


async def confirm_mfa_for_user(db: AsyncSession, user: User, code: str) -> None:
    """Verify TOTP code and enable MFA for the user."""
    if not user.mfa_secret or not verify_totp_code(user.mfa_secret, code):
        raise AuthenticationError("Invalid TOTP verification code")
    user.mfa_enabled = True
    await record_audit_event(
        db,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=str(user.id),
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    await db.commit()


async def create_password_reset_token(db: AsyncSession, email: str) -> str | None:
    """Create a short-lived password reset token if the user exists."""
    user = (
        await db.execute(select(User).where(User.email == email.strip().lower()))
    ).scalar_one_or_none()
    if user is None:
        return None
    raw_token = generate_opaque_token(32)
    reset_record = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=datetime.now(UTC) + timedelta(minutes=30),
    )
    db.add(reset_record)
    await record_audit_event(
        db,
        action="auth.password_reset.requested",
        resource_type="user",
        resource_id=str(user.id),
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    await db.commit()
    return raw_token


async def consume_password_reset_token(
    db: AsyncSession, *, token: str, new_password: str
) -> None:
    """Verify reset token, update password, and revoke active sessions."""
    token_hash = hash_token(token)
    record = (
        await db.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
        )
    ).scalar_one_or_none()
    if (
        record is None
        or record.used_at is not None
        or _ensure_utc(record.expires_at) < datetime.now(UTC)
    ):
        raise AuthenticationError("Invalid or expired password reset token")

    user = (await db.execute(select(User).where(User.id == record.user_id))).scalar_one()
    user.password_hash = hash_password(new_password)
    record.used_at = datetime.now(UTC)

    # Revoke all existing sessions for security
    sessions = (
        await db.execute(
            select(UserSession).where(
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    now = datetime.now(UTC)
    for s in sessions:
        s.revoked_at = now

    await record_audit_event(
        db,
        action="auth.password_reset.completed",
        resource_type="user",
        resource_id=str(user.id),
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    await db.commit()


async def register_organization_and_admin(
    db: AsyncSession,
    *,
    organization_name: str,
    organization_slug: str,
    admin_email: str,
    admin_full_name: str,
    admin_password: str,
) -> tuple[Organization, User]:
    """Self-service tenant onboarding: creates an organization and its org_admin."""
    slug = organization_slug.strip().lower()
    email = admin_email.strip().lower()

    if (
        await db.execute(select(Organization).where(Organization.slug == slug))
    ).scalar_one_or_none():
        raise ConflictError("Organization slug already exists")
    if (await db.execute(select(User).where(User.email == email))).scalar_one_or_none():
        raise ConflictError("Email is already registered")

    org_admin_role = (
        await db.execute(select(Role).where(Role.name == "org_admin"))
    ).scalar_one()

    org = Organization(name=organization_name.strip(), slug=slug)
    db.add(org)
    await db.flush()

    user = User(
        organization_id=org.id,
        role_id=org_admin_role.id,
        email=email,
        full_name=admin_full_name.strip(),
        password_hash=hash_password(admin_password),
        is_active=True,
    )
    db.add(user)
    await db.flush()

    await record_audit_event(
        db,
        action="tenant.registered",
        resource_type="organization",
        resource_id=str(org.id),
        organization_id=org.id,
        actor_user_id=user.id,
        actor_email=user.email,
        details={"slug": org.slug},
    )
    await db.commit()
    return org, user
