"""Authentication, token rotation, MFA, and password reset tests."""

from httpx import AsyncClient
import pyotp

from app.core.config import get_settings


async def test_bootstrap_admin_login_refresh_and_logout(client: AsyncClient) -> None:
    settings = get_settings()
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": settings.bootstrap_admin_password,
        },
    )
    assert login_res.status_code == 200
    tokens = login_res.json()
    assert tokens["token_type"] == "bearer"
    assert tokens["user"]["role"] == "super_admin"

    # /me returns profile + permissions
    me_res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_res.status_code == 200
    assert "org:write" in me_res.json()["permissions"]

    # Refresh token rotation works and invalidates old refresh token
    refresh_res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refresh_res.status_code == 200
    new_tokens = refresh_res.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Reusing the rotated-out refresh token must fail and revoke session
    reuse_res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert reuse_res.status_code == 401

    # Access token from revoked session is now rejected
    after_revoke = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert after_revoke.status_code == 401


async def test_mfa_enrollment_and_enforcement(client: AsyncClient) -> None:
    settings = get_settings()
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": settings.bootstrap_admin_password,
        },
    )
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    setup_res = await client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup_res.status_code == 200
    secret = setup_res.json()["secret"]

    code = pyotp.TOTP(secret).now()
    verify_res = await client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers,
        json={"code": code},
    )
    assert verify_res.status_code == 200

    # Login without MFA code must now fail
    no_mfa = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": settings.bootstrap_admin_password,
        },
    )
    assert no_mfa.status_code == 401

    # Login with valid TOTP code succeeds
    with_mfa = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": settings.bootstrap_admin_password,
            "mfa_code": pyotp.TOTP(secret).now(),
        },
    )
    assert with_mfa.status_code == 200


async def test_password_reset_flow(client: AsyncClient) -> None:
    settings = get_settings()
    req_res = await client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": settings.bootstrap_admin_email},
    )
    assert req_res.status_code == 200
    reset_token = req_res.json()["dev_reset_token"]

    confirm_res = await client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": "NewStrongPassword!99"},
    )
    assert confirm_res.status_code == 200

    # Old password fails, new password succeeds
    old_login = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": settings.bootstrap_admin_password,
        },
    )
    assert old_login.status_code == 401

    new_login = await client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.bootstrap_admin_email,
            "password": "NewStrongPassword!99",
        },
    )
    assert new_login.status_code == 200
