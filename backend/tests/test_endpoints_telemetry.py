"""Backend tests for endpoint enrollment, agent auth, heartbeats, telemetry, and tenant isolation."""

from datetime import UTC, datetime
import time
import uuid

from httpx import AsyncClient

from app.core.config import get_settings
from tests.conftest import login_and_get_headers


async def _create_enrollment_key(client: AsyncClient, headers: dict[str, str], name: str) -> str:
    res = await client.post(
        "/api/v1/api-keys",
        headers=headers,
        json={"name": name, "scope": "agent_enrollment"},
    )
    assert res.status_code == 201, res.text
    return res.json()["raw_key"]


async def test_endpoint_enrollment_heartbeat_telemetry_and_revocation(
    client: AsyncClient,
) -> None:
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )
    enroll_key = await _create_enrollment_key(client, admin_headers, "win-fleet")

    # 1. Invalid enrollment key fails
    bad_enroll = await client.post(
        "/api/v1/endpoints/enroll",
        headers={"X-Enrollment-Key": "aegis_invalid_key"},
        json={"hostname": "bad-host", "os_name": "Linux", "os_version": "6.8"},
    )
    assert bad_enroll.status_code == 401

    # 2. Valid enrollment succeeds and issues per-device secret
    enroll_res = await client.post(
        "/api/v1/endpoints/enroll",
        headers={"X-Enrollment-Key": enroll_key},
        json={
            "hostname": "ws-sec-01",
            "os_name": "Windows",
            "os_version": "10.0.22631",
            "architecture": "AMD64",
            "agent_version": "0.2.0",
            "ip_address": "10.20.30.40",
        },
    )
    assert enroll_res.status_code == 201, enroll_res.text
    enroll_data = enroll_res.json()
    endpoint_id = enroll_data["endpoint_id"]
    agent_headers = {
        "X-Agent-Id": endpoint_id,
        "X-Agent-Secret": enroll_data["agent_secret"],
        "X-Request-Timestamp": str(int(time.time())),
    }

    # 3. Config sync works for authenticated agent
    cfg_res = await client.get("/api/v1/endpoints/agent/config", headers=agent_headers)
    assert cfg_res.status_code == 200
    assert cfg_res.json()["heartbeat_interval_seconds"] == 30

    # 4. Replay timestamp outside 300s window is rejected
    stale_headers = {
        "X-Agent-Id": endpoint_id,
        "X-Agent-Secret": enroll_data["agent_secret"],
        "X-Request-Timestamp": str(int(time.time()) - 1000),
    }
    assert (await client.get("/api/v1/endpoints/agent/config", headers=stale_headers)).status_code == 401

    # 5. Send heartbeat
    hb_res = await client.post(
        "/api/v1/heartbeats",
        headers=agent_headers,
        json={
            "cpu_percent": 18.5,
            "memory_percent": 52.3,
            "disk_percent": 41.0,
            "logged_in_users": ["analyst1"],
            "agent_health": "healthy",
        },
    )
    assert hb_res.status_code == 201, hb_res.text

    # 6. Send telemetry batch (process, network, file) + duplicate nonce replay check
    shared_nonce = uuid.uuid4().hex
    now_iso = datetime.now(UTC).isoformat()
    batch_payload = {
        "events": [
            {
                "event_type": "process",
                "severity": "informational",
                "source": "psutil_process",
                "nonce": shared_nonce,
                "occurred_at": now_iso,
                "payload": {
                    "pid": 4120,
                    "ppid": 1000,
                    "process_name": "python.exe",
                    "executable_path": "C:\\Python312\\python.exe",
                    "username": "analyst1",
                    "file_sha256": "a" * 64,
                    "cpu_percent": 2.4,
                    "memory_percent": 1.1,
                },
            },
            {
                "event_type": "network",
                "severity": "informational",
                "source": "psutil_network",
                "nonce": uuid.uuid4().hex,
                "occurred_at": now_iso,
                "payload": {
                    "pid": 4120,
                    "process_name": "python.exe",
                    "protocol": "tcp",
                    "local_address": "10.20.30.40",
                    "local_port": 51234,
                    "remote_address": "93.184.216.34",
                    "remote_port": 443,
                    "connection_state": "ESTABLISHED",
                    "is_external": True,
                },
            },
            {
                "event_type": "file",
                "severity": "medium",
                "source": "watchdog_fim",
                "nonce": uuid.uuid4().hex,
                "occurred_at": now_iso,
                "payload": {
                    "action": "modified",
                    "file_path": "C:\\Windows\\System32\\drivers\\etc\\hosts",
                    "file_sha256": "b" * 64,
                    "file_size_bytes": 824,
                    "is_executable": False,
                },
            },
        ]
    }
    ev_res = await client.post("/api/v1/events", headers=agent_headers, json=batch_payload)
    assert ev_res.status_code == 202, ev_res.text
    assert ev_res.json() == {"accepted": 3, "duplicates_skipped": 0}

    # Replaying the exact same batch skips all 3 duplicates
    replay_res = await client.post("/api/v1/events", headers=agent_headers, json=batch_payload)
    assert replay_res.status_code == 202
    assert replay_res.json() == {"accepted": 0, "duplicates_skipped": 3}

    # 7. SOC API views reflect enrolled endpoint, heartbeat, and typed telemetry
    list_res = await client.get("/api/v1/endpoints?search=ws-sec-01", headers=admin_headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    detail_res = await client.get(f"/api/v1/endpoints/{endpoint_id}", headers=admin_headers)
    assert detail_res.status_code == 200
    assert detail_res.json()["latest_heartbeat"]["cpu_percent"] == 18.5

    procs = (await client.get(f"/api/v1/endpoints/{endpoint_id}/processes", headers=admin_headers)).json()
    assert len(procs) == 1
    assert procs[0]["process_name"] == "python.exe"

    nets = (await client.get(f"/api/v1/endpoints/{endpoint_id}/network", headers=admin_headers)).json()
    assert len(nets) == 1
    assert nets[0]["remote_port"] == 443

    files = (await client.get(f"/api/v1/endpoints/{endpoint_id}/files", headers=admin_headers)).json()
    assert len(files) == 1
    assert files[0]["action"] == "modified"

    events = (await client.get(f"/api/v1/events?endpoint_id={endpoint_id}", headers=admin_headers)).json()
    assert len(events) == 3

    # 8. Revoking endpoint credential immediately blocks future agent requests
    revoke_res = await client.post(f"/api/v1/endpoints/{endpoint_id}/revoke", headers=admin_headers)
    assert revoke_res.status_code == 200
    assert (await client.get("/api/v1/endpoints/agent/config", headers=agent_headers)).status_code == 401


async def test_endpoint_and_event_tenant_isolation(client: AsyncClient) -> None:
    # Create Tenant A and Tenant B
    await client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Tenant One",
            "organization_slug": "tenant-one",
            "admin_email": "admin@one.example.com",
            "admin_full_name": "Admin One",
            "admin_password": "TenantOnePass!123",
        },
    )
    await client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": "Tenant Two",
            "organization_slug": "tenant-two",
            "admin_email": "admin@two.example.com",
            "admin_full_name": "Admin Two",
            "admin_password": "TenantTwoPass!123",
        },
    )
    h1 = await login_and_get_headers(client, "admin@one.example.com", "TenantOnePass!123")
    h2 = await login_and_get_headers(client, "admin@two.example.com", "TenantTwoPass!123")

    key1 = await _create_enrollment_key(client, h1, "t1-key")
    enroll = await client.post(
        "/api/v1/endpoints/enroll",
        headers={"X-Enrollment-Key": key1},
        json={"hostname": "t1-linux-01", "os_name": "Linux", "os_version": "Ubuntu 24.04"},
    )
    ep_id = enroll.json()["endpoint_id"]

    # Tenant Two cannot see or inspect Tenant One's endpoint
    t2_list = (await client.get("/api/v1/endpoints", headers=h2)).json()
    assert t2_list == []
    assert (await client.get(f"/api/v1/endpoints/{ep_id}", headers=h2)).status_code == 403
    assert (await client.get(f"/api/v1/endpoints/{ep_id}/processes", headers=h2)).status_code == 403
    assert (await client.post(f"/api/v1/endpoints/{ep_id}/revoke", headers=h2)).status_code == 403
