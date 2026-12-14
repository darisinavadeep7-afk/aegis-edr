"""Linux-specific endpoint telemetry adapter."""

from datetime import UTC, datetime
from pathlib import Path
import platform
import socket
from typing import Any

from aegis_agent.adapters.base import PlatformAdapter


class LinuxAdapter(PlatformAdapter):
    """Collects Linux OS metadata, systemd/cron persistence diffs, and auth log tails."""

    def __init__(self) -> None:
        self._seen_cron_units: set[str] | None = None
        self._auth_offset: int | None = None

    def get_os_metadata(self) -> dict[str, str]:
        hostname = socket.gethostname()
        ip_addr = "127.0.0.1"
        try:
            ip_addr = socket.gethostbyname(hostname)
        except OSError:
            pass
        os_release = platform.release()
        os_pretty = Path("/etc/os-release")
        if os_pretty.exists():
            for line in os_pretty.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("PRETTY_NAME="):
                    os_release = line.split("=", 1)[1].strip().strip('"')
                    break
        return {
            "hostname": hostname,
            "os_name": "Linux",
            "os_version": os_release,
            "architecture": platform.machine() or "x86_64",
            "ip_address": ip_addr,
        }

    def _snapshot_persistence_files(self) -> set[str]:
        found: set[str] = set()
        for base in (Path("/etc/cron.d"), Path("/etc/systemd/system")):
            if base.exists():
                try:
                    for item in base.iterdir():
                        found.add(str(item))
                except OSError:
                    continue
        return found

    def collect_persistence_indicators(self) -> list[dict[str, Any]]:
        """Detect newly created cron or systemd service unit files."""
        current = self._snapshot_persistence_files()
        if self._seen_cron_units is None:
            self._seen_cron_units = current
            return []

        events: list[dict[str, Any]] = []
        for path in sorted(current - self._seen_cron_units):
            events.append(
                {
                    "event_type": "security",
                    "severity": "medium",
                    "source": "linux_persistence_monitor",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "payload": {
                        "category": "persistence_change",
                        "file_path": path,
                    },
                }
            )
        self._seen_cron_units = current
        return events

    def collect_security_events(self) -> list[dict[str, Any]]:
        """Tail readable Linux auth logs for failed/accepted authentication events."""
        events: list[dict[str, Any]] = []
        for log_path in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            if not log_path.exists():
                continue
            try:
                size = log_path.stat().st_size
                if self._auth_offset is None or size < self._auth_offset:
                    self._auth_offset = size
                    return []
                with log_path.open("r", encoding="utf-8", errors="ignore") as fh:
                    fh.seek(self._auth_offset)
                    lines = fh.readlines()
                    self._auth_offset = fh.tell()
                for line in lines[-50:]:
                    lower = line.lower()
                    if "failed password" in lower or "authentication failure" in lower:
                        events.append(
                            {
                                "event_type": "security",
                                "severity": "medium",
                                "source": "linux_auth_log",
                                "occurred_at": datetime.now(UTC).isoformat(),
                                "payload": {
                                    "category": "auth_failure",
                                    "raw_message": line.strip()[:512],
                                },
                            }
                        )
            except OSError:
                continue
            break
        return events
