"""Secure HTTPS transport client with TLS verification, retries, and replay headers."""

import time
from typing import Any

import httpx

from aegis_agent.config import AgentConfig
from aegis_agent.storage import AgentCredentials


class AgentTransport:
    """HTTP/HTTPS client communicating with the AegisEDR central control plane."""

    def __init__(
        self,
        config: AgentConfig,
        credentials: AgentCredentials | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.config = config
        self.credentials = credentials
        verify: bool | str = (
            config.ca_bundle_path if config.ca_bundle_path else config.verify_tls
        )
        self._client = client or httpx.Client(
            base_url=config.server_url.rstrip("/"),
            verify=verify,
            timeout=15.0,
        )

    def close(self) -> None:
        self._client.close()

    def _agent_headers(self) -> dict[str, str]:
        if not self.credentials:
            raise RuntimeError("Agent is not enrolled")
        return {
            "X-Agent-Id": self.credentials.endpoint_id,
            "X-Agent-Secret": self.credentials.agent_secret,
            "X-Request-Timestamp": str(int(time.time())),
        }

    def enroll(self, enrollment_key: str, host_info: dict[str, Any]) -> tuple[AgentCredentials, dict]:
        """Enroll endpoint with tenant API key and return per-device credentials."""
        res = self._client.post(
            "/endpoints/enroll",
            headers={"X-Enrollment-Key": enrollment_key},
            json=host_info,
        )
        res.raise_for_status()
        body = res.json()
        creds = AgentCredentials(
            endpoint_id=body["endpoint_id"],
            organization_id=body["organization_id"],
            agent_secret=body["agent_secret"],
        )
        self.credentials = creds
        return creds, body.get("config", {})

    def send_heartbeat(self, metrics: dict[str, Any]) -> dict[str, Any]:
        """Send system health heartbeat with retry on transient server errors."""
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                res = self._client.post(
                    "/heartbeats",
                    headers=self._agent_headers(),
                    json=metrics,
                )
                res.raise_for_status()
                return res.json()
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                last_exc = exc
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403):
                    raise
                time.sleep(min(2**attempt, 4))
        raise last_exc  # type: ignore[misc]

    def fetch_config(self) -> dict[str, Any]:
        """Synchronize remote configuration from the control plane."""
        res = self._client.get("/endpoints/agent/config", headers=self._agent_headers())
        res.raise_for_status()
        return res.json()

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Transmit a batch of telemetry events to POST /events."""
        res = self._client.post(
            "/events",
            headers=self._agent_headers(),
            json={"events": events},
        )
        res.raise_for_status()
        return res.json()

    def fetch_pending_actions(self) -> list[dict[str, Any]]:
        """Poll for analyst-approved response actions targeting this endpoint."""
        res = self._client.get("/response/agent/pending", headers=self._agent_headers())
        res.raise_for_status()
        return res.json()

    def report_action_result(
        self, action_id: str, succeeded: bool, result_output: str
    ) -> dict[str, Any]:
        """Report response action execution result back to the control plane."""
        res = self._client.post(
            f"/response/agent/results/{action_id}",
            headers=self._agent_headers(),
            json={"succeeded": succeeded, "result_output": result_output},
        )
        res.raise_for_status()
        return res.json()
