"""Phase 6, 7, and 8 tests: Malware/YARA, Ransomware, Threat Intel/STIX, Beacons, MITRE, Incidents, Response."""

from datetime import UTC, datetime, timedelta
import time
import uuid

from httpx import AsyncClient

from app.core.config import get_settings
from tests.conftest import login_and_get_headers


async def _setup_enrolled_endpoint(client: AsyncClient, admin_headers: dict[str, str], hostname: str) -> tuple[str, dict[str, str]]:
    key_res = await client.post(
        "/api/v1/api-keys",
        headers=admin_headers,
        json={"name": f"key-{hostname}", "scope": "agent_enrollment"},
    )
    enroll_res = await client.post(
        "/api/v1/endpoints/enroll",
        headers={"X-Enrollment-Key": key_res.json()["raw_key"]},
        json={"hostname": hostname, "os_name": "Windows", "os_version": "10.0.22631"},
    )
    ep_id = enroll_res.json()["endpoint_id"]
    agent_headers = {
        "X-Agent-Id": ep_id,
        "X-Agent-Secret": enroll_res.json()["agent_secret"],
        "X-Request-Timestamp": str(int(time.time())),
    }
    return ep_id, agent_headers


async def test_malware_yara_and_threat_intel_stix_flow(client: AsyncClient) -> None:
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )

    # 1. YARA static scan detects benign EICAR marker without executing binaries
    scan_res = await client.post(
        "/api/v1/malware/yara-rules/scan-sample",
        headers=admin_headers,
        json={"sample_text": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"},
    )
    assert scan_res.status_code == 200
    assert len(scan_res.json()["yara_matches"]) >= 1

    # 2. Custom YARA rule creation
    yara_create = await client.post(
        "/api/v1/malware/yara-rules",
        headers=admin_headers,
        json={
            "name": "Custom Lab Marker",
            "severity": "medium",
            "description": "Detects lab test token",
            "yara_source": 'rule LabMarker { strings: $m = "AEGIS_LAB_MARKER" condition: $m }',
        },
    )
    assert yara_create.status_code == 201

    # 3. STIX 2.1 bundle import & SHA-256 hash lookup
    bad_hash = "d" * 64
    stix_res = await client.post(
        "/api/v1/threat-intel/stix/import",
        headers=admin_headers,
        json={
            "source_name": "STIX-Lab-Feed",
            "bundle": {
                "type": "bundle",
                "objects": [
                    {
                        "type": "indicator",
                        "pattern": f"[file:hashes.'SHA-256' = '{bad_hash}']",
                        "confidence": 95,
                    },
                    {
                        "type": "indicator",
                        "pattern": "[ipv4-addr:value = '198.51.100.99']",
                        "confidence": 88,
                    },
                ],
            },
        },
    )
    assert stix_res.status_code == 200
    assert stix_res.json()["imported"] == 2

    hash_check = await client.post(
        "/api/v1/malware/analyze-hash",
        headers=admin_headers,
        json={"sha256": bad_hash},
    )
    assert hash_check.status_code == 200
    assert hash_check.json()["known_malicious"] is True

    # 4. MITRE ATT&CK coverage matrix returns versioned coverage
    mitre = await client.get("/api/v1/mitre/coverage", headers=admin_headers)
    assert mitre.status_code == 200
    assert mitre.json()["attack_version"] == "16.1"
    assert mitre.json()["covered_techniques"] >= 6


async def test_ransomware_behavior_and_network_beacon_detection(client: AsyncClient) -> None:
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )
    ep_id, agent_headers = await _setup_enrolled_endpoint(client, admin_headers, "lab-ransom-01")

    # Emit 14 file renames/writes with .locked extension across 5 directories + 5 periodic beacon connections
    events = []
    base_dt = datetime.now(UTC) - timedelta(minutes=5)
    for i in range(15):
        events.append(
            {
                "event_type": "file",
                "severity": "medium",
                "source": "watchdog_fim",
                "nonce": uuid.uuid4().hex,
                "occurred_at": (base_dt + timedelta(seconds=i * 2)).isoformat(),
                "payload": {
                    "action": "moved" if i % 2 == 0 else "modified",
                    "file_path": f"C:\\Users\\demo\\dir_{i % 5}\\file_{i}.locked",
                    "previous_path": f"C:\\Users\\demo\\dir_{i % 5}\\file_{i}.docx",
                    "file_size_bytes": 4096,
                    "is_executable": False,
                },
            }
        )
    for j in range(5):
        events.append(
            {
                "event_type": "network",
                "severity": "informational",
                "source": "psutil_network",
                "nonce": uuid.uuid4().hex,
                "occurred_at": (base_dt + timedelta(seconds=j * 30)).isoformat(),
                "payload": {
                    "pid": 5100,
                    "process_name": "beacon_sim.exe",
                    "protocol": "tcp",
                    "local_address": "10.0.0.5",
                    "local_port": 50000 + j,
                    "remote_address": "93.184.216.34",
                    "remote_port": 8443,
                    "connection_state": "ESTABLISHED",
                    "is_external": True,
                },
            }
        )

    ingest = await client.post("/api/v1/events", headers=agent_headers, json={"events": events})
    assert ingest.status_code == 202

    # Evaluate ransomware behavior
    rw_res = await client.post(f"/api/v1/ransomware/evaluate/{ep_id}", headers=admin_headers)
    assert rw_res.status_code == 200
    assert rw_res.json()["behavioral_score"] >= 60
    assert "never deletes user files" in rw_res.json()["safety_policy"]

    # Check network beacon detection
    net_res = await client.get("/api/v1/network/threats", headers=admin_headers)
    assert net_res.status_code == 200
    beacons = net_res.json()["beacon_candidates"]
    assert len(beacons) >= 1
    assert beacons[0]["remote_address"] == "93.184.216.34"


async def test_incident_correlation_and_policy_gated_response(client: AsyncClient) -> None:
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )
    ep_id, agent_headers = await _setup_enrolled_endpoint(client, admin_headers, "lab-resp-01")

    # Trigger an alert via encoded powershell simulation
    await client.post(
        "/api/v1/events",
        headers=agent_headers,
        json={
            "events": [
                {
                    "event_type": "process",
                    "severity": "informational",
                    "source": "psutil_process",
                    "nonce": uuid.uuid4().hex,
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "payload": {
                        "pid": 7777,
                        "process_name": "powershell.exe",
                        "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
                    },
                }
            ]
        },
    )

    # Correlate alerts into incident, add note & evidence, check timeline & export
    corr = await client.post("/api/v1/incidents/correlate", headers=admin_headers)
    assert corr.status_code == 200
    assert len(corr.json()) == 1
    inc_id = corr.json()[0]["id"]

    upd = await client.patch(
        f"/api/v1/incidents/{inc_id}",
        headers=admin_headers,
        json={"status": "investigating", "append_note": "Confirmed encoded PowerShell test"},
    )
    assert upd.status_code == 200

    ev = await client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers=admin_headers,
        json={"evidence_type": "process_dump", "summary": "Command-line metadata captured"},
    )
    assert ev.status_code == 201

    timeline = (await client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=admin_headers)).json()
    assert len(timeline) >= 4

    exported = (await client.get(f"/api/v1/incidents/{inc_id}/export", headers=admin_headers)).json()
    assert exported["incident"]["id"] == inc_id

    # Protected process termination is rejected by allowlist
    bad_proc = await client.post(
        "/api/v1/response/actions",
        headers=admin_headers,
        json={
            "endpoint_id": ep_id,
            "action_type": "terminate_process",
            "parameters": {"pid": 500, "process_name": "lsass.exe"},
        },
    )
    assert bad_proc.status_code == 403

    # Default organization policy is monitor_only -> approval blocked until switched to approval_required
    act_res = await client.post(
        "/api/v1/response/actions",
        headers=admin_headers,
        json={"endpoint_id": ep_id, "action_type": "isolate_endpoint", "parameters": {}},
    )
    assert act_res.status_code == 201
    act_id = act_res.json()["id"]
    assert act_res.json()["status"] == "pending_approval"

    blocked_approve = await client.post(
        f"/api/v1/response/actions/{act_id}/approve", headers=admin_headers
    )
    assert blocked_approve.status_code == 403

    # Switch organization policy to approval_required and approve action
    orgs = (await client.get("/api/v1/organizations", headers=admin_headers)).json()
    org_id = orgs[0]["id"]
    await client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=admin_headers,
        json={"response_policy_mode": "approval_required"},
    )

    approved = await client.post(
        f"/api/v1/response/actions/{act_id}/approve", headers=admin_headers
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    # Agent polls pending action and reports completion
    pending = (
        await client.get("/api/v1/response/agent/pending", headers=agent_headers)
    ).json()
    assert len(pending) == 1
    assert pending[0]["id"] == act_id

    result = await client.post(
        f"/api/v1/response/agent/results/{act_id}",
        headers=agent_headers,
        json={"succeeded": True, "result_output": "Endpoint isolated"},
    )
    assert result.status_code == 200
    assert result.json()["status"] == "completed"
