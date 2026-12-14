"""Tests for agent offline SQLite buffer, self-integrity check, and HTTP transport."""

from datetime import UTC, datetime
import json
from pathlib import Path
import uuid

import httpx

from aegis_agent.agent_runner import AegisAgentRunner, compute_agent_integrity_manifest
from aegis_agent.config import AgentConfig
from aegis_agent.storage import OfflineBuffer


def test_offline_buffer_fifo_and_capacity_eviction(tmp_path: Path) -> None:
    buf = OfflineBuffer(tmp_path / "buf.db", max_events=3)
    events = [
        {"nonce": f"n{i}", "event_type": "process", "payload": {"pid": i}}
        for i in range(5)
    ]
    buf.enqueue(events)
    assert buf.count() == 3

    batch = buf.peek_batch(limit=2)
    assert len(batch) == 2
    assert [ev["nonce"] for _, ev in batch] == ["n2", "n3"]

    buf.ack_batch([row_id for row_id, _ in batch])
    assert buf.count() == 1


def test_agent_integrity_manifest() -> None:
    manifest = compute_agent_integrity_manifest()
    assert len(manifest) >= 5
    assert all(len(h) == 64 for h in manifest.values())


def test_agent_enroll_and_offline_flush_with_mock_transport(tmp_path: Path) -> None:
    fail_mode = {"offline": True}
    received_batches: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/endpoints/enroll":
            assert request.headers.get("X-Enrollment-Key") == "enroll_secret"
            return httpx.Response(
                201,
                json={
                    "endpoint_id": str(uuid.uuid4()),
                    "organization_id": str(uuid.uuid4()),
                    "credential_id": str(uuid.uuid4()),
                    "agent_secret": "agsec_test_12345",
                    "config": {
                        "heartbeat_interval_seconds": 30,
                        "telemetry_interval_seconds": 15,
                        "batch_size": 25,
                    },
                },
            )
        if request.url.path == "/api/v1/heartbeats":
            if fail_mode["offline"]:
                raise httpx.ConnectError("network down", request=request)
            return httpx.Response(201, json={"status": "ok"})
        if request.url.path == "/api/v1/events":
            if fail_mode["offline"]:
                raise httpx.ConnectError("network down", request=request)
            body = json.loads(request.content.decode("utf-8"))
            received_batches.append(body)
            return httpx.Response(
                202, json={"accepted": len(body["events"]), "duplicates_skipped": 0}
            )
        return httpx.Response(404)

    cfg = AgentConfig(server_url="https://mock.local/api/v1", state_dir=tmp_path)
    runner = AegisAgentRunner(cfg)
    runner.transport._client = httpx.Client(
        base_url="https://mock.local/api/v1",
        transport=httpx.MockTransport(handler),
    )

    creds = runner.enroll("enroll_secret")
    assert creds.agent_secret == "agsec_test_12345"

    # Cycle 1 while offline: heartbeat fails, events are buffered locally
    res1 = runner.run_cycle(include_baseline=True)
    assert res1["heartbeat_sent"] is False
    assert res1["buffered"] > 0
    assert len(received_batches) == 0

    # Cycle 2 after reconnect: heartbeat succeeds and buffered events flush cleanly
    fail_mode["offline"] = False
    res2 = runner.run_cycle(include_baseline=False)
    assert res2["heartbeat_sent"] is True
    assert res2["buffered"] == 0
    assert len(received_batches) >= 1
    assert res2["tamper_ok"] is True
    assert datetime.now(UTC).year >= 2026
