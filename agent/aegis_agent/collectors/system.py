"""System telemetry collector (CPU, memory, disk, logged-in users, agent self-health)."""

from datetime import UTC, datetime
import getpass
import os
import platform
from typing import Any

import psutil


def get_primary_disk_percent() -> float:
    anchor = os.environ.get("SystemDrive", "C:") + "\\" if platform.system().lower().startswith("win") else "/"
    try:
        return round(psutil.disk_usage(anchor).percent, 2)
    except OSError:
        return 0.0


def _safe_logged_in_users() -> list[str]:
    try:
        users = sorted({u.name for u in psutil.users() if u.name})
        if users:
            return users
    except (PermissionError, OSError, RuntimeError):
        pass
    try:
        return [getpass.getuser()]
    except Exception:
        return []


def collect_system_heartbeat(agent_version: str, tamper_ok: bool = True) -> dict[str, Any]:
    """Collect current host health and logged-in user list."""
    users = _safe_logged_in_users()
    health = "healthy" if tamper_ok else "tamper_warning"
    return {
        "cpu_percent": round(psutil.cpu_percent(interval=0.1), 2),
        "memory_percent": round(psutil.virtual_memory().percent, 2),
        "disk_percent": get_primary_disk_percent(),
        "logged_in_users": users,
        "agent_health": health,
        "agent_version": agent_version,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
