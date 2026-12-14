"""Multi-tenant isolation tests."""

from httpx import AsyncClient

from tests.conftest import login_and_get_headers


async def test_cross_tenant_isolation(client: AsyncClient) -> None:
    # Register Tenant Alpha and Tenant Beta
    alpha_reg = await client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Alpha Corp",
            "organization_slug": "alpha-corp",
            "admin_email": "admin@alpha.example.com",
            "admin_full_name": "Alpha Admin",
            "admin_password": "AlphaPassword!123",
        },
    )
    assert alpha_reg.status_code == 201
    alpha_org_id = alpha_reg.json()["id"]

    beta_reg = await client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Beta Corp",
            "organization_slug": "beta-corp",
            "admin_email": "admin@beta.example.com",
            "admin_full_name": "Beta Admin",
            "admin_password": "BetaPassword!123",
        },
    )
    assert beta_reg.status_code == 201
    beta_org_id = beta_reg.json()["id"]

    alpha_headers = await login_and_get_headers(client, "admin@alpha.example.com", "AlphaPassword!123")
    beta_headers = await login_and_get_headers(client, "admin@beta.example.com", "BetaPassword!123")

    # Alpha creates a user inside Alpha
    alpha_user_res = await client.post(
        "/api/v1/users",
        headers=alpha_headers,
        json={
            "email": "analyst@alpha.example.com",
            "full_name": "Alpha Analyst",
            "password": "AlphaAnalyst!123",
            "role": "soc_analyst",
        },
    )
    assert alpha_user_res.status_code == 201
    alpha_user_id = alpha_user_res.json()["id"]

    # Beta cannot view Alpha organization
    assert (
        await client.get(f"/api/v1/organizations/{alpha_org_id}", headers=beta_headers)
    ).status_code == 403

    # Beta listing users only sees Beta users, never Alpha users
    beta_users = (await client.get("/api/v1/users", headers=beta_headers)).json()
    beta_emails = {u["email"] for u in beta_users}
    assert "admin@beta.example.com" in beta_emails
    assert "analyst@alpha.example.com" not in beta_emails

    # Beta querying Alpha's organization_id directly is denied
    assert (
        await client.get(
            f"/api/v1/users?organization_id={alpha_org_id}", headers=beta_headers
        )
    ).status_code == 403

    # Beta modifying Alpha's user is denied
    assert (
        await client.patch(
            f"/api/v1/users/{alpha_user_id}",
            headers=beta_headers,
            json={"is_active": False},
        )
    ).status_code == 403

    # Beta cannot escalate an org user to super_admin
    assert (
        await client.post(
            "/api/v1/users",
            headers=beta_headers,
            json={
                "email": "escalate@beta.example.com",
                "full_name": "Escalator",
                "password": "BetaPassword!123",
                "role": "super_admin",
            },
        )
    ).status_code == 403

    # Beta API key creation is isolated from Alpha
    beta_key = await client.post(
        "/api/v1/api-keys",
        headers=beta_headers,
        json={"name": "beta-enroll", "scope": "agent_enrollment"},
    )
    assert beta_key.status_code == 201
    beta_key_id = beta_key.json()["id"]
    assert beta_key.json()["organization_id"] == beta_org_id

    # Alpha cannot revoke Beta's API key
    assert (
        await client.delete(f"/api/v1/api-keys/{beta_key_id}", headers=alpha_headers)
    ).status_code == 403
