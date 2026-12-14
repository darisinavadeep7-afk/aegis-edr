"""Windows-specific endpoint telemetry adapter."""

from datetime import UTC, datetime
import os
from pathlib import Path
import platform
import socket
from typing import Any

from aegis_agent.adapters.base import PlatformAdapter


class WindowsAdapter(PlatformAdapter):
    """Collects Windows OS metadata, Run-key persistence entries, and startup artifacts."""

    def __init__(self) -> None:
        self._seen_run_entries: dict[str, str] | None = None

    def get_os_metadata(self) -> dict[str, str]:
        hostname = socket.gethostname()
        ip_addr = ""
        try:
            ip_addr = socket.gethostbyname(hostname)
        except OSError:
            ip_addr = "127.0.0.1"
        return {
            "hostname": hostname,
            "os_name": "Windows",
            "os_version": platform.version(),
            "architecture": platform.machine() or "AMD64",
            "ip_address": ip_addr,
        }

    def _read_run_keys(self) -> dict[str, str]:
        entries: dict[str, str] = {}
        try:
            import winreg  # type: ignore[import-not-found]
        except ImportError:
            return entries

        hives = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        ]
        for root, subkey, label in hives:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                    idx = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, idx)
                            entries[f"{label}\\{subkey}\\{name}"] = str(value)
                            idx += 1
                        except OSError:
                            break
            except OSError:
                continue
        return entries

    def collect_persistence_indicators(self) -> list[dict[str, Any]]:
        """Detect changes in Windows Registry Run keys since last poll."""
        current = self._read_run_keys()
        if self._seen_run_entries is None:
            self._seen_run_entries = current
            return []

        events: list[dict[str, Any]] = []
        for k, v in current.items():
            if k not in self._seen_run_entries or self._seen_run_entries[k] != v:
                events.append(
                    {
                        "event_type": "security",
                        "severity": "medium",
                        "source": "windows_registry_run",
                        "occurred_at": datetime.now(UTC).isoformat(),
                        "payload": {
                            "category": "persistence_change",
                            "registry_path": k,
                            "value": v,
                            "previous_value": self._seen_run_entries.get(k),
                        },
                    }
                )
        self._seen_run_entries = current
        return events

    def collect_security_events(self) -> list[dict[str, Any]]:
        """Check Windows Startup folder for newly added executables/scripts."""
        events: list[dict[str, Any]] = []
        startup_dirs = [
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        ]
        for folder in startup_dirs:
            try:
                if not folder.exists():
                    continue
                for child in folder.iterdir():
                    if child.is_file() and child.suffix.lower() in {".bat", ".cmd", ".ps1", ".vbs", ".exe"}:
                        events.append(
                            {
                                "event_type": "security",
                                "severity": "low",
                                "source": "windows_startup_folder",
                                "occurred_at": datetime.now(UTC).isoformat(),
                                "payload": {
                                    "category": "startup_item_observed",
                                    "file_path": str(child),
                                },
                            }
                        )
            except OSError:
                continue
        return events
