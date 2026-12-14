"""Phase 4 & 5 tests: rule detections, safe attack simulations, AI metrics, drift, and lifecycle."""

from datetime import UTC, datetime
from pathlib import Path
import time
import uuid

from httpx import AsyncClient
import numpy as np

from app.core.config import get_settings
from app.ml.anomaly_detector import (
    compute_feature_drift,
    train_and_evaluate_isolation_forest,
)
from tests.conftest import login_and_get_headers


def test_isolation_forest_validation_metrics_and_drift(tmp_path: Path) -> None:
    """Verify Isolation Forest precision, recall, F1, FPR, FNR, and drift detection."""
    artifact = tmp_path / "if_model.joblib"
    detector, metrics = train_and_evaluate_isolation_forest(artifact_path=artifact)

    assert artifact.exists()
    assert metrics["precision"] >= 0.80
    assert metrics["recall"] >= 0.90
    assert metrics["f1_score"] >= 0.85
    assert metrics["false_positive_rate"] <= 0.10
    assert metrics["false_negative_rate"] <= 0.10

    # Normal vector should have lower anomaly score and no drift
    normal_vec = np.array([[8, 6, 0, 0, 2, 0, 3, 5, 0.05, 0.4, 0]], dtype=float)
    normal_eval = detector.score_vector(normal_vec)
    assert normal_eval["anomaly_score"] < 55

    # Extreme anomalous vector (process burst + temp exec + mass file mods + auth failures)
    anom_vec = np.array([[90, 35, 3, 6, 95, 12, 30, 100, 0.8, 4.5, 18]], dtype=float)
    anom_eval = detector.score_vector(anom_vec)
    assert anom_eval["is_outlier"] is True
    assert anom_eval["anomaly_score"] >= 60
    assert len(anom_eval["top_contributors"]) > 0

    # Drift detection flags significant mean shift
    drift_none = compute_feature_drift(detector, normal_vec)
    assert drift_none["drift_detected"] is False
    drift_high = compute_feature_drift(detector, anom_vec)
    assert drift_high["drift_detected"] is True


async def test_safe_simulated_attack_scenarios_trigger_detections_and_alerts(
    client: AsyncClient,
) -> None:
    """Simulate benign attack telemetry patterns and verify detections, scoring, hunting, and triage."""
    settings = get_settings()
    admin_headers = await login_and_get_headers(
        client, settings.bootstrap_admin_email, settings.bootstrap_admin_password
    )

    key_res = await client.post(
        "/api/v1/api-keys",
        headers=admin_headers,
        json={"name": "sim-enroll", "scope": "agent_enrollment"},
    )
    enroll_key = key_res.json()["raw_key"]

    enroll_res = await client.post(
        "/api/v1/endpoints/enroll",
        headers={"X-Enrollment-Key": enroll_key},
        json={"hostname": "lab-sim-01", "os_name": "Windows", "os_version": "10.0.22631"},
    )
    assert enroll_res.status_code == 201
    ep_id = enroll_res.json()["endpoint_id"]
    agent_headers = {
        "X-Agent-Id": ep_id,
        "X-Agent-Secret": enroll_res.json()["agent_secret"],
        "X-Request-Timestamp": str(int(time.time())),
    }

    now_iso = datetime.now(UTC).isoformat()
    simulated_events = [
        # 1. Suspicious encoded script execution + suspicious parent-child + temp dir exec
        {
            "event_type": "process",
            "severity": "informational",
            "source": "psutil_process",
            "nonce": uuid.uuid4().hex,
            "occurred_at": now_iso,
            "payload": {
                "pid": 8801,
                "ppid": 4400,
                "process_name": "powershell.exe",
                "executable_path": "C:\\Users\\lab\\AppData\\Local\\Temp\\powershell.exe",
                "command_line": "powershell.exe -EncodedCommand SQBFAFgAIAAoACcAaABlAGwAbABvACcAKQ==",
                "username": "labuser",
                "ancestry": [{"pid": 4400, "name": "winword.exe"}],
            },
        },
        # 2. Suspicious outbound connection to port 4444
        {
            "event_type": "network",
            "severity": "medium",
            "source": "psutil_network",
            "nonce": uuid.uuid4().hex,
            "occurred_at": now_iso,
            "payload": {
                "pid": 8801,
                "process_name": "powershell.exe",
                "protocol": "tcp",
                "local_address": "10.0.0.15",
                "local_port": 54321,
                "remote_address": "203.0.113.44",
                "remote_port": 4444,
                "connection_state": "ESTABLISHED",
                "is_external": True,
            },
        },
        # 3. Unauthorized persistence modification
        {
            "event_type": "security",
            "severity": "medium",
            "source": "windows_registry_run",
            "nonce": uuid.uuid4().hex,
            "occurred_at": now_iso,
            "payload": {
                "category": "persistence_change",
                "registry_path": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                "value": "C:\\Users\\lab\\AppData\\Local\\Temp\\updater.bat",
            },
        },
    ]
    # 4. Repeated auth failures (5 failures)
    for _ in range(5):
        simulated_events.append(
            {
                "event_type": "security",
                "severity": "medium",
                "source": "linux_auth_log",
                "nonce": uuid.uuid4().hex,
                "occurred_at": now_iso,
                "payload": {"category": "auth_failure", "raw_message": "Failed password for root"},
            }
        )
    # 5. Mass file modification burst (26 harmless temp file events)
    for i in range(26):
        simulated_events.append(
            {
                "event_type": "file",
                "severity": "informational",
                "source": "watchdog_fim",
                "nonce": uuid.uuid4().hex,
                "occurred_at": now_iso,
                "payload": {
                    "action": "modified",
                    "file_path": f"C:\\LabDocs\\doc_{i}.txt",
                    "file_size_bytes": 128,
                    "is_executable": False,
                },
            }
        )

    ingest_res = await client.post(
        "/api/v1/events",
        headers=agent_headers,
        json={"events": simulated_events},
    )
    assert ingest_res.status_code == 202

    # Verify DetectionResults created with explainable evidence and risk scores
    dets = (await client.get(f"/api/v1/detections?endpoint_id={ep_id}", headers=admin_headers)).json()
    assert len(dets) >= 6
    categories = {d["category"] for d in dets}
    assert "execution" in categories
    assert "persistence" in categories
    assert "command_and_control" in categories
    assert "impact" in categories
    assert "privilege_escalation" in categories

    # Verify alerts generated and triage works
    alerts = (await client.get(f"/api/v1/alerts?endpoint_id={ep_id}", headers=admin_headers)).json()
    assert len(alerts) >= 6
    triage_res = await client.patch(
        f"/api/v1/alerts/{alerts[0]['id']}",
        headers=admin_headers,
        json={"status": "investigating"},
    )
    assert triage_res.status_code == 200
    assert triage_res.json()["status"] == "investigating"

    # Verify endpoint risk score updated above 0
    ep_detail = (await client.get(f"/api/v1/endpoints/{ep_id}", headers=admin_headers)).json()
    assert ep_detail["risk_score"] >= 70

    # Verify Threat Hunting search finds encoded command
    hunt_res = (
        await client.get("/api/v1/hunting/search?q=EncodedCommand", headers=admin_headers)
    ).json()
    assert hunt_res["backend"] == "database"
    assert len(hunt_res["results"]) == 1

    # Verify ML model lifecycle: list -> train -> deploy -> rollback -> drift
    models = (await client.get("/api/v1/ml/models", headers=admin_headers)).json()
    assert len(models) >= 1
    first_model_id = models[0]["id"]

    train_res = await client.post(
        "/api/v1/ml/train",
        headers=admin_headers,
        json={"name": "aegis-isolation-forest", "contamination": 0.04, "auto_deploy": True},
    )
    assert train_res.status_code == 201
    new_model_id = train_res.json()["id"]
    assert train_res.json()["status"] == "active"

    rollback_res = await client.post(
        f"/api/v1/ml/models/{first_model_id}/rollback",
        headers=admin_headers,
    )
    assert rollback_res.status_code == 200
    assert rollback_res.json()["status"] == "active"
    assert rollback_res.json()["id"] != new_model_id

    drift = (await client.get("/api/v1/ml/drift", headers=admin_headers)).json()
    assert "mean_z_shift" in drift
