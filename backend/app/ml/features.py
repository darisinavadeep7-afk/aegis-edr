"""Feature engineering for behavioral endpoint anomaly detection."""

from datetime import UTC, datetime, timedelta
import math
from typing import Any
import uuid

import numpy as np
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.endpoint import EndpointHeartbeat
from app.models.telemetry import (
    FileTelemetry,
    NetworkTelemetry,
    ProcessTelemetry,
    SecurityEvent,
)

FEATURE_NAMES: list[str] = [
    "process_exec_count",
    "unique_process_names",
    "suspicious_parent_child_count",
    "temp_dir_exec_count",
    "file_mod_rate",
    "executable_file_events",
    "unique_dest_ips",
    "outbound_conn_frequency",
    "unusual_hour_ratio",
    "cpu_deviation",
    "auth_failure_count",
]

TEMP_MARKERS = ("\\temp\\", "\\appdata\\local\\temp\\", "/tmp/", "/dev/shm/", "/var/tmp/")
SCRIPT_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh"}
SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "chrome.exe", "msedge.exe"}
EXEC_EXTENSIONS = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".sh", ".so", ".elf")


async def extract_endpoint_features(
    db: AsyncSession,
    *,
    endpoint_id: uuid.UUID,
    window_minutes: int = 60,
) -> tuple[dict[str, float], np.ndarray, dict[str, Any]]:
    """Extract normalized behavioral feature vector and baseline stats for an endpoint."""
    now = datetime.now(UTC)
    window_start = now - timedelta(minutes=window_minutes)

    procs = (
        await db.execute(
            select(ProcessTelemetry).where(
                ProcessTelemetry.endpoint_id == endpoint_id,
                ProcessTelemetry.recorded_at >= window_start,
            )
        )
    ).scalars().all()

    nets = (
        await db.execute(
            select(NetworkTelemetry).where(
                NetworkTelemetry.endpoint_id == endpoint_id,
                NetworkTelemetry.recorded_at >= window_start,
            )
        )
    ).scalars().all()

    files = (
        await db.execute(
            select(FileTelemetry).where(
                FileTelemetry.endpoint_id == endpoint_id,
                FileTelemetry.recorded_at >= window_start,
            )
        )
    ).scalars().all()

    sec_events = (
        await db.execute(
            select(SecurityEvent).where(
                SecurityEvent.endpoint_id == endpoint_id,
                SecurityEvent.occurred_at >= window_start,
            )
        )
    ).scalars().all()

    hbs = (
        await db.execute(
            select(EndpointHeartbeat)
            .where(EndpointHeartbeat.endpoint_id == endpoint_id)
            .order_by(EndpointHeartbeat.recorded_at.desc())
            .limit(30)
        )
    ).scalars().all()

    # Process features
    process_exec_count = float(len(procs))
    unique_process_names = float(len({p.process_name.lower() for p in procs}))
    temp_dir_exec_count = float(
        sum(
            1
            for p in procs
            if p.executable_path and any(m in p.executable_path.lower() for m in TEMP_MARKERS)
        )
    )

    # Check parent-child counts from SecurityEvent payloads
    suspicious_parent_child_count = 0.0
    unusual_hours = 0
    auth_failure_count = 0.0
    for ev in sec_events:
        occ = ev.occurred_at if ev.occurred_at.tzinfo else ev.occurred_at.replace(tzinfo=UTC)
        if occ.hour < 6 or occ.hour >= 22:
            unusual_hours += 1
        payload = ev.payload or {}
        if ev.event_type == "process":
            pname = str(payload.get("process_name") or "").lower()
            ancestry = payload.get("ancestry") or []
            if pname in SCRIPT_CHILDREN and ancestry:
                if str(ancestry[0].get("name") or "").lower() in SUSPICIOUS_PARENTS:
                    suspicious_parent_child_count += 1.0
        elif ev.event_type == "security" and payload.get("category") == "auth_failure":
            auth_failure_count += 1.0

    unusual_hour_ratio = (
        round(unusual_hours / len(sec_events), 4) if sec_events else 0.0
    )

    # File features
    file_mod_rate = float(len(files))
    executable_file_events = float(
        sum(1 for f in files if f.file_path.lower().endswith(EXEC_EXTENSIONS))
    )

    # Network features
    dest_ips = {n.remote_address for n in nets if n.remote_address}
    unique_dest_ips = float(len(dest_ips))
    outbound_conn_frequency = float(sum(1 for n in nets if n.remote_address))

    # Behavioral baseline deviation from recent heartbeats
    cpu_deviation = 0.0
    baseline_cpu_mean = 0.0
    baseline_cpu_std = 1.0
    if len(hbs) >= 3:
        cpus = [h.cpu_percent for h in hbs[1:]]
        baseline_cpu_mean = sum(cpus) / len(cpus)
        variance = sum((c - baseline_cpu_mean) ** 2 for c in cpus) / len(cpus)
        baseline_cpu_std = max(math.sqrt(variance), 5.0)
        cpu_deviation = round(abs(hbs[0].cpu_percent - baseline_cpu_mean) / baseline_cpu_std, 3)

    feature_dict = {
        "process_exec_count": process_exec_count,
        "unique_process_names": unique_process_names,
        "suspicious_parent_child_count": suspicious_parent_child_count,
        "temp_dir_exec_count": temp_dir_exec_count,
        "file_mod_rate": file_mod_rate,
        "executable_file_events": executable_file_events,
        "unique_dest_ips": unique_dest_ips,
        "outbound_conn_frequency": outbound_conn_frequency,
        "unusual_hour_ratio": unusual_hour_ratio,
        "cpu_deviation": cpu_deviation,
        "auth_failure_count": auth_failure_count,
    }
    vector = np.array([[feature_dict[name] for name in FEATURE_NAMES]], dtype=float)
    baseline_meta = {
        "window_minutes": window_minutes,
        "heartbeat_samples": len(hbs),
        "baseline_cpu_mean": round(baseline_cpu_mean, 2),
        "baseline_cpu_std": round(baseline_cpu_std, 2),
    }
    return feature_dict, vector, baseline_meta
