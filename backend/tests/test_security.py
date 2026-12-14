"""Security regression tests (unauthenticated access, headers, invalid tokens, weak passwords)."""

from httpx import AsyncClient


async def test_unauthenticated_endpoints_rejected(client: AsyncClient) -> None:
    for path in ("/api/v1/auth/me", "/api/v1/users", "/api/v1/organizations", "/api/v1/dashboard/summary"):
        res = await client.get(path)
        assert res.status_code == 401


async def test_forged_jwt_rejected(client: AsyncClient) -> None:
    res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.invalid"},
    )
    assert res.status_code == 401


async def test_security_headers_present(client: AsyncClient) -> None:
    res = await client.get("/api/v1/health/live")
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Cache-Control") == "no-store"


async def test_weak_password_rejected_on_registration(client: AsyncClient) -> None:
    res = await client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Weak Org",
            "organization_slug": "weak-org",
            "admin_email": "weak@aegisedr.example.com",
            "admin_full_name": "Weak User",
            "admin_password": "password123",
        },
    )
    assert res.status_code == 422
