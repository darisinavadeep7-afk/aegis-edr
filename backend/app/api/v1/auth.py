"""Authentication, MFA, session management, and tenant registration routes."""

from datetime import UTC, datetime
import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_context
from app.core.config import get_settings
from app.db.session import get_db
from app.models.user import UserSession
from app.schemas.auth import (
    AuthenticatedUserInfo,
    LoginRequest,
    MFASetupResponse,
    MFAVerifyRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    RefreshRequest,
    RegisterTenantRequest,
    SessionOut,
    TokenResponse,
)
from app.schemas.common import MessageResponse
from app.schemas.organization import OrganizationOut
from app.services.auth_service import (
    authenticate_user,
    confirm_mfa_for_user,
    consume_password_reset_token,
    create_password_reset_token,
    logout_session,
    refresh_session_tokens,
    register_organization_and_admin,
    setup_mfa_for_user,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _build_token_response(result: dict, permissions: list[str] | None = None) -> TokenResponse:
    user = result["user"]
    return TokenResponse(
        access_token=result["access_token"],
        refresh_token=result["refresh_token"],
        token_type=result["token_type"],
        expires_in=result["expires_in"],
        user=AuthenticatedUserInfo(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            organization_id=user.organization_id,
            organization_name=result["organization_name"],
            role=result["role_name"],
            mfa_enabled=user.mfa_enabled,
            permissions=permissions or [],
        ),
    )


@router.post("/register", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
async def register_tenant(
    payload: RegisterTenantRequest,
    db: AsyncSession = Depends(get_db),
) -> OrganizationOut:
    """Create a new tenant organization and its initial organization administrator."""
    org, _user = await register_organization_and_admin(
        db,
        organization_name=payload.organization_name,
        organization_slug=payload.organization_slug,
        admin_email=payload.admin_email,
        admin_full_name=payload.admin_full_name,
        admin_password=payload.admin_password,
    )
    return OrganizationOut.model_validate(org)


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Authenticate with email/password (+ optional TOTP) and issue JWT pair."""
    result = await authenticate_user(
        db,
        email=payload.email,
        password=payload.password,
        mfa_code=payload.mfa_code,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return _build_token_response(result)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    payload: RefreshRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Rotate refresh token and issue a fresh access token."""
    result = await refresh_session_tokens(
        db,
        refresh_token=payload.refresh_token,
        ip_address=request.client.host if request.client else None,
    )
    return _build_token_response(result)


@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke the current authenticated session."""
    await logout_session(
        db,
        session_id=ctx.session_id,
        user=ctx.user,
        ip_address=request.client.host if request.client else None,
    )
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=AuthenticatedUserInfo)
async def get_me(ctx: AuthContext = Depends(get_current_context)) -> AuthenticatedUserInfo:
    """Return current authenticated user, tenant, role, and permission claims."""
    return AuthenticatedUserInfo(
        id=ctx.user.id,
        email=ctx.user.email,
        full_name=ctx.user.full_name,
        organization_id=ctx.organization.id,
        organization_name=ctx.organization.name,
        role=ctx.role_name,
        mfa_enabled=ctx.user.mfa_enabled,
        permissions=sorted(ctx.permissions),
    )


@router.post("/mfa/setup", response_model=MFASetupResponse)
async def mfa_setup(
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> MFASetupResponse:
    """Generate TOTP MFA secret and provisioning URI for the current user."""
    secret, uri = await setup_mfa_for_user(db, ctx.user)
    return MFASetupResponse(secret=secret, provisioning_uri=uri)


@router.post("/mfa/verify", response_model=MessageResponse)
async def mfa_verify(
    payload: MFAVerifyRequest,
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Verify TOTP code and activate MFA on the current user account."""
    await confirm_mfa_for_user(db, ctx.user, payload.code)
    return MessageResponse(message="MFA enabled successfully")


@router.post("/password-reset/request")
async def password_reset_request(
    payload: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Request a password reset token (returns token only in development/test)."""
    raw_token = await create_password_reset_token(db, payload.email)
    settings = get_settings()
    response: dict = {
        "message": "If the account exists, a password reset instruction has been issued."
    }
    if raw_token and settings.env in ("development", "test"):
        response["dev_reset_token"] = raw_token
    return response


@router.post("/password-reset/confirm", response_model=MessageResponse)
async def password_reset_confirm(
    payload: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Reset user password using a valid reset token."""
    await consume_password_reset_token(
        db, token=payload.token, new_password=payload.new_password
    )
    return MessageResponse(message="Password updated successfully")


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> list[SessionOut]:
    """List active sessions belonging to the current user."""
    rows = (
        await db.execute(
            select(UserSession)
            .where(
                UserSession.user_id == ctx.user.id,
                UserSession.revoked_at.is_(None),
            )
            .order_by(UserSession.created_at.desc())
        )
    ).scalars().all()
    return [
        SessionOut(
            id=row.id,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            created_at=row.created_at,
            expires_at=row.expires_at,
            is_current=(row.id == ctx.session_id),
        )
        for row in rows
    ]


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
async def revoke_session(
    session_id: uuid.UUID,
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke one of the current user's active sessions."""
    session = (
        await db.execute(
            select(UserSession).where(
                UserSession.id == session_id,
                UserSession.user_id == ctx.user.id,
            )
        )
    ).scalar_one_or_none()
    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(UTC)
        await db.commit()
    return MessageResponse(message="Session revoked")
