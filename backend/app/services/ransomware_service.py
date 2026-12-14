"""Behavior-based ransomware detection and process-to-file correlation."""

from datetime import UTC, datetime, timedelta
from pathlib import PurePath
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import DetectionResult
from app.models.endpoint import Endpoint
from app.models.incident import Alert
from app.models.telemetry import FileTelemetry, ProcessTelemetry
from app.services.scoring_service import score_to_severity

RANSOMWARE_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".enc",
    ".crypt",
    ".crypted",
    ".lockbit",
    ".blackcat",
    ".akira",
    ".ryuk",
    ".ransom",
    ".wncry",
}


def _extract_directory(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    idx = norm.rfind("/")
    return norm[:idx] if idx > 0 else norm


async def evaluate_endpoint_ransomware_behavior(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    window_minutes: int = 10,
    persist_alert_if_high: bool = True,
) -> dict[str, Any]:
    """Analyze rapid writes, renames, extension churn, multi-dir spread, and process correlation."""
    now = datetime.now(UTC)
    window_start = now - timedelta(minutes=window_minutes)

    files = (
        await db.execute(
            select(FileTelemetry)
            .where(
                FileTelemetry.organization_id == organization_id,
                FileTelemetry.endpoint_id == endpoint_id,
                FileTelemetry.recorded_at >= window_start,
            )
            .order_by(FileTelemetry.recorded_at.desc())
        )
    ).scalars().all()

    procs = (
        await db.execute(
            select(ProcessTelemetry)
            .where(
                ProcessTelemetry.organization_id == organization_id,
                ProcessTelemetry.endpoint_id == endpoint_id,
                ProcessTelemetry.recorded_at >= window_start,
            )
            .order_by(ProcessTelemetry.recorded_at.desc())
            .limit(25)
        )
    ).scalars().all()

    rapid_writes = sum(1 for f in files if f.action in ("created", "modified"))
    renames = sum(1 for f in files if f.action == "moved")
    deletions = sum(1 for f in files if f.action == "deleted")
    suspicious_ext_hits = [
        f.file_path
        for f in files
        if PurePath(f.file_path).suffix.lower() in RANSOMWARE_EXTENSIONS
    ]
    unique_dirs = {_extract_directory(f.file_path) for f in files}

    # Behavioral scoring (0-100)
    score = 0
    reasons: list[str] = []
    if rapid_writes >= 25:
        score += 35
        reasons.append(f"High-frequency file writes ({rapid_writes} in {window_minutes}m)")
    elif rapid_writes >= 12:
        score += 18
        reasons.append(f"Elevated file write rate ({rapid_writes} in {window_minutes}m)")

    if renames >= 8:
        score += 25
        reasons.append(f"Unusual bulk file renaming/moves ({renames})")
    if len(suspicious_ext_hits) >= 3:
        score += 35
        reasons.append(f"Suspicious ransomware-associated extensions ({len(suspicious_ext_hits)})")
    elif len(suspicious_ext_hits) >= 1:
        score += 20
        reasons.append(f"Suspicious encrypted extension observed ({len(suspicious_ext_hits)})")

    if len(unique_dirs) >= 4 and len(files) >= 15:
        score += 15
        reasons.append(f"Cross-directory modification spread ({len(unique_dirs)} directories)")
    if deletions >= 15:
        score += 15
        reasons.append(f"Unexpected bulk file deletion pattern ({deletions})")

    score = min(100, score)
    severity = score_to_severity(score)

    correlated_procs = [
        {
            "pid": p.pid,
            "process_name": p.process_name,
            "executable_path": p.executable_path,
            "username": p.username,
            "cpu_percent": p.cpu_percent,
        }
        for p in procs[:8]
    ]

    if persist_alert_if_high and score >= 60:
        det = DetectionResult(
            organization_id=organization_id,
            endpoint_id=endpoint_id,
            category="ransomware_behavior",
            severity=severity,
            risk_score=score,
            confidence=0.84,
            explanation="; ".join(reasons) or "Ransomware behavioral threshold exceeded.",
            evidence={
                "rapid_writes": rapid_writes,
                "renames": renames,
                "deletions": deletions,
                "suspicious_extensions": suspicious_ext_hits[:10],
                "unique_directories": len(unique_dirs),
                "correlated_processes": correlated_procs[:5],
            },
            recommended_action="request_endpoint_isolation_and_preserve_evidence",
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(det)
        await db.flush()
        db.add(
            Alert(
                organization_id=organization_id,
                endpoint_id=endpoint_id,
                detection_id=det.id,
                title="Ransomware Behavioral Activity Suspected",
                severity=severity,
                risk_score=score,
                status="open",
            )
        )
        await db.commit()

    return {
        "endpoint_id": str(endpoint_id),
        "window_minutes": window_minutes,
        "behavioral_score": score,
        "severity": severity,
        "metrics": {
            "rapid_writes": rapid_writes,
            "renames": renames,
            "deletions": deletions,
            "suspicious_extension_count": len(suspicious_ext_hits),
            "unique_directories_touched": len(unique_dirs),
        },
        "reasons": reasons,
        "correlated_processes": correlated_procs,
        "containment_recommendation": (
            "Recommend analyst-approved endpoint isolation and process termination."
            if score >= 60
            else "Continue monitoring; below automated containment threshold."
        ),
        "safety_policy": "AegisEDR preserves forensic evidence, never deletes user files, and does not claim automatic decryption.",
    }


async def list_tenant_ransomware_activity(
    db: AsyncSession, *, organization_id: uuid.UUID
) -> dict[str, Any]:
    """Summarize ransomware behavioral metrics across all tenant endpoints."""
    endpoints = (
        await db.execute(
            select(Endpoint).where(Endpoint.organization_id == organization_id).limit(50)
        )
    ).scalars().all()

    summaries = []
    for ep in endpoints:
        eval_res = await evaluate_endpoint_ransomware_behavior(
            db,
            organization_id=organization_id,
            endpoint_id=ep.id,
            window_minutes=15,
            persist_alert_if_high=False,
        )
        eval_res["hostname"] = ep.hostname
        summaries.append(eval_res)

    detections = (
        await db.execute(
            select(DetectionResult)
            .where(
                DetectionResult.organization_id == organization_id,
                DetectionResult.category.in_(["ransomware_behavior", "impact"]),
            )
            .order_by(DetectionResult.last_seen_at.desc())
            .limit(30)
        )
    ).scalars().all()

    return {
        "endpoints": summaries,
        "detections": [
            {
                "id": str(d.id),
                "endpoint_id": str(d.endpoint_id),
                "severity": d.severity,
                "risk_score": d.risk_score,
                "explanation": d.explanation,
                "last_seen_at": d.last_seen_at.isoformat(),
            }
            for d in detections
        ],
    }
