"""Main background runner, self-integrity tamper check, and offline buffer flusher."""

import hashlib
from pathlib import Path
import platform
import signal
import time
from typing import Any
import uuid

import httpx

from aegis_agent.adapters.base import PlatformAdapter
from aegis_agent.adapters.linux import LinuxAdapter
from aegis_agent.adapters.windows import WindowsAdapter
from aegis_agent.collectors.file import FileMonitor
from aegis_agent.collectors.network import NetworkCollector
from aegis_agent.collectors.process import ProcessCollector
from aegis_agent.collectors.system import collect_system_heartbeat
from aegis_agent.config import AgentConfig
from aegis_agent.response_executor import execute_allowlisted_action
from aegis_agent.storage import AgentCredentials, OfflineBuffer
from aegis_agent.transport import AgentTransport


def select_platform_adapter() -> PlatformAdapter:
    if platform.system().lower().startswith("win"):
        return WindowsAdapter()
    return LinuxAdapter()


def compute_agent_integrity_manifest() -> dict[str, str]:
    """Hash core agent Python source files at startup for tamper detection."""
    root = Path(__file__).resolve().parent
    manifest: dict[str, str] = {}
    for py_file in sorted(root.rglob("*.py")):
        manifest[str(py_file)] = hashlib.sha256(py_file.read_bytes()).hexdigest()
    return manifest


class AegisAgentRunner:
    """Coordinates telemetry collection, offline buffering, heartbeats, and config sync."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.credentials = AgentCredentials.load(config.credentials_path)
        self.buffer = OfflineBuffer(
            config.buffer_db_path, max_events=config.max_buffer_events
        )
        self.transport = AgentTransport(config=config, credentials=self.credentials)
        self.adapter = select_platform_adapter()
        self.process_collector = ProcessCollector()
        self.network_collector = NetworkCollector()
        self.file_monitor = FileMonitor(config.monitored_paths)
        self._baseline_manifest = compute_agent_integrity_manifest()
        self._running = False

    def verify_self_integrity(self) -> bool:
        current = compute_agent_integrity_manifest()
        return current == self._baseline_manifest

    def enroll(self, enrollment_key: str) -> AgentCredentials:
        host_meta = self.adapter.get_os_metadata()
        host_meta["agent_version"] = self.config.agent_version
        creds, remote_cfg = self.transport.enroll(enrollment_key, host_meta)
        creds.save(self.config.credentials_path)
        self.credentials = creds

        if remote_cfg:
            self.config.heartbeat_interval_seconds = int(
                remote_cfg.get(
                    "heartbeat_interval_seconds", self.config.heartbeat_interval_seconds
                )
            )
            self.config.telemetry_interval_seconds = int(
                remote_cfg.get(
                    "telemetry_interval_seconds", self.config.telemetry_interval_seconds
                )
            )
            self.config.batch_size = int(
                remote_cfg.get("batch_size", self.config.batch_size)
            )
        self.config.save()
        return creds

    def collect_once(self, include_baseline: bool = False) -> list[dict[str, Any]]:
        """Run one collection cycle across process, network, file, and platform adapters."""
        events: list[dict[str, Any]] = []
        events.extend(
            self.process_collector.collect(include_existing_on_first_run=include_baseline)
        )
        events.extend(
            self.network_collector.collect(include_existing_on_first_run=include_baseline)
        )
        events.extend(self.file_monitor.drain_events())

        for sec_ev in (
            self.adapter.collect_persistence_indicators()
            + self.adapter.collect_security_events()
        ):
            sec_ev.setdefault("nonce", uuid.uuid4().hex)
            events.append(sec_ev)
        return events

    def flush_buffer(self) -> int:
        """Flush buffered events in batches; stop immediately on transport failure."""
        total_sent = 0
        while True:
            batch = self.buffer.peek_batch(limit=self.config.batch_size)
            if not batch:
                break
            row_ids = [row_id for row_id, _ in batch]
            events = [ev for _, ev in batch]
            self.transport.send_events(events)
            self.buffer.ack_batch(row_ids)
            total_sent += len(events)
        return total_sent

    def run_cycle(self, include_baseline: bool = False) -> dict[str, int | bool]:
        """Execute one heartbeat + telemetry collection + flush cycle."""
        tamper_ok = self.verify_self_integrity()
        host_meta = self.adapter.get_os_metadata()
        hb_payload = collect_system_heartbeat(
            self.config.agent_version, tamper_ok=tamper_ok
        )
        hb_payload["ip_address"] = host_meta.get("ip_address")
        hb_payload["os_version"] = host_meta.get("os_version")

        hb_ok = False
        try:
            self.transport.send_heartbeat(hb_payload)
            hb_ok = True
        except (httpx.TransportError, httpx.HTTPStatusError):
            hb_ok = False

        events = self.collect_once(include_baseline=include_baseline)
        self.buffer.enqueue(events)

        flushed = 0
        try:
            flushed = self.flush_buffer()
            for act in self.transport.fetch_pending_actions():
                ok, out = execute_allowlisted_action(
                    action_type=act["action_type"],
                    parameters=act.get("parameters") or {},
                    state_dir=self.config.state_dir,
                )
                self.transport.report_action_result(act["id"], ok, out)
        except (httpx.TransportError, httpx.HTTPStatusError):
            pass

        return {
            "heartbeat_sent": hb_ok,
            "collected": len(events),
            "flushed": flushed,
            "buffered": self.buffer.count(),
            "tamper_ok": tamper_ok,
        }

    def run_forever(self) -> None:
        if not self.credentials:
            raise RuntimeError("Agent must be enrolled before starting service loop")

        self._running = True

        def _handle_stop(_signum, _frame) -> None:
            self._running = False

        signal.signal(signal.SIGINT, _handle_stop)
        signal.signal(signal.SIGTERM, _handle_stop)

        self.file_monitor.start()
        last_hb = 0.0
        last_tel = 0.0
        first_cycle = True

        try:
            while self._running:
                now = time.monotonic()
                if now - last_hb >= self.config.heartbeat_interval_seconds:
                    tamper_ok = self.verify_self_integrity()
                    hb = collect_system_heartbeat(
                        self.config.agent_version, tamper_ok=tamper_ok
                    )
                    try:
                        self.transport.send_heartbeat(hb)
                    except (httpx.TransportError, httpx.HTTPStatusError):
                        pass
                    last_hb = now

                if now - last_tel >= self.config.telemetry_interval_seconds:
                    events = self.collect_once(include_baseline=first_cycle)
                    first_cycle = False
                    self.buffer.enqueue(events)
                    try:
                        self.flush_buffer()
                    except (httpx.TransportError, httpx.HTTPStatusError):
                        pass
                    last_tel = now

                time.sleep(1.0)
        finally:
            self.file_monitor.stop()
            self.transport.close()
