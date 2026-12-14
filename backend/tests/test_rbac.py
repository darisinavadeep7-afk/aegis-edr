"""Role-Based Access Control (RBAC) enforcement tests."""

from httpx import AsyncClient

from app.core.config import get_settings
from tests.conftest import login_and_get_headers


async def test_rbac_role_permissions(client: AsyncClient) -> None:
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )

    # Create a read_only_auditor and a soc_analyst
    auditor_res = await client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "auditor@aegisedr.example.com",
            "full_name": "SOC Auditor",
            "password": "AuditorPassword!123",
            "role": "read_only_auditor",
        },
    )
    assert auditor_res.status_code == 201

    analyst_res = await client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "email": "analyst@aegisedr.example.com",
            "full_name": "SOC Analyst",
            "password": "AnalystPassword!123",
            "role": "soc_analyst",
        },
    )
    assert analyst_res.status_code == 201

    auditor_headers = await login_and_get_headers(
        client, "auditor@aegisedr.example.com", "AuditorPassword!123"
    )
    analyst_headers = await login_and_get_headers(
        client, "analyst@aegisedr.example.com", "AnalystPassword!123"
    )

    # Auditor can read audit logs, cannot create users or organizations
    assert (await client.get("/api/v1/audit-logs", headers=auditor_headers)).status_code == 200
    assert (
        await client.post(
            "/api/v1/users",
            headers=auditor_headers,
            json={
                "email": "x@aegisedr.example.com",
                "full_name": "X",
                "password": "StrongPassword!123",
                "role": "soc_analyst",
            },
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/organizations",
            headers=auditor_headers,
            json={"name": "Rogue Org", "slug": "rogue-org"},
        )
    ).status_code == 403

    # Analyst cannot read audit logs or create API keys
    assert (await client.get("/api/v1/audit-logs", headers=analyst_headers)).status_code == 403
    assert (
        await client.post(
            "/api/v1/api-keys",
            headers=analyst_headers,
            json={"name": "key1", "scope": "agent_enrollment"},
        )
    ).status_code == 403
