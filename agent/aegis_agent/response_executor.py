"""Safe, allowlisted endpoint containment executor (never runs arbitrary shell commands)."""

import ipaddress
from pathlib import Path
import shutil
from typing import Any
import uuid

import psutil

PROTECTED_PROCESS_NAMES = {
    "system",
    "init",
    "systemd",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "svchost.exe",
    "sshd",
}


def execute_allowlisted_action(
    *,
    action_type: str,
    parameters: dict[str, Any],
    state_dir: Path,
) -> tuple[bool, str]:
    """Execute a strictly allowlisted local response action without spawning shells."""
    if action_type == "terminate_process":
        pid = parameters.get("pid")
        if not isinstance(pid, int) or pid <= 4:
            return False, "Invalid PID for termination"
        try:
            proc = psutil.Process(pid)
            pname = proc.name().lower()
            if pname in PROTECTED_PROCESS_NAMES:
                return False, f"Refused: '{pname}' is a protected system process"
            proc.terminate()
            proc.wait(timeout=5)
            return True, f"Terminated process {pname} (PID {pid})"
        except psutil.NoSuchProcess:
            return True, f"Process PID {pid} already exited"
        except (psutil.AccessDenied, psutil.TimeoutExpired, OSError) as exc:
            return False, f"Process termination failed: {exc}"

    if action_type == "quarantine_file":
        src_raw = str(parameters.get("file_path") or "").strip()
        src = Path(src_raw)
        if not src.exists() or not src.is_file():
            return False, f"Target file not found: {src_raw}"
        quarantine_dir = state_dir / "quarantine"
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        dest = quarantine_dir / f"{uuid.uuid4().hex}_{src.name}.quarantined"
        try:
            shutil.move(str(src), str(dest))
            return True, f"Quarantined '{src}' -> '{dest}' (preserved, not deleted)"
        except OSError as exc:
            return False, f"File quarantine failed: {exc}"

    if action_type == "block_network_destination":
        ip_raw = str(parameters.get("remote_address") or "").strip()
        try:
            ipaddress.ip_address(ip_raw)
        except ValueError:
            return False, f"Invalid IP address: {ip_raw}"
        blocklist_file = state_dir / "blocked_ips.txt"
        blocklist_file.parent.mkdir(parents=True, exist_ok=True)
        existing = blocklist_file.read_text(encoding="utf-8") if blocklist_file.exists() else ""
        if ip_raw not in existing.splitlines():
            with blocklist_file.open("a", encoding="utf-8") as fh:
                fh.write(f"{ip_raw}\n")
        return True, f"Recorded validated destination block for {ip_raw}"

    if action_type in ("isolate_endpoint", "unisolate_endpoint"):
        iso_marker = state_dir / "isolated.flag"
        if action_type == "isolate_endpoint":
            iso_marker.write_text("isolated\n", encoding="utf-8")
            return True, "Endpoint isolation state recorded locally"
        if iso_marker.exists():
            iso_marker.unlink()
        return True, "Endpoint isolation lifted locally"

    if action_type == "collect_forensic_telemetry":
        return True, "Forensic collection cycle requested"

    return False, f"Unsupported action_type: {action_type}"
