"""Enterprise PDF and CSV security reporting service."""

import csv
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import uuid

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import DetectionResult
from app.models.endpoint import Endpoint
from app.models.incident import Alert, Incident
from app.models.reporting import Report
from app.models.response import ResponseAction
from app.services.audit_service import record_audit_event
from app.services.threat_intel_service import get_mitre_coverage

REPORTS_DIR = Path(__file__).resolve().parents[2] / "generated_reports"


async def _collect_report_rows(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    report_type: str,
    filters: dict[str, Any],
) -> tuple[list[str], list[list[str]], str]:
    """Query tenant-scoped records for the requested report type."""
    severity_filter = filters.get("severity")
    endpoint_filter = filters.get("endpoint_id")
    incident_status_filter = filters.get("incident_status")

    if report_type == "endpoint_health":
        rows = (
            await db.execute(
                select(Endpoint).where(Endpoint.organization_id == organization_id)
            )
        ).scalars().all()
        headers = ["Hostname", "OS", "IP Address", "Agent", "Status", "Risk Score"]
        data = [
            [
                r.hostname,
                f"{r.os_name} {r.os_version}",
                r.ip_address or "N/A",
                r.agent_version,
                r.status,
                str(r.risk_score),
            ]
            for r in rows
        ]
        return headers, data, f"Total endpoints: {len(rows)}"

    if report_type == "incident_summary":
        stmt = select(Incident).where(Incident.organization_id == organization_id)
        if severity_filter:
            stmt = stmt.where(Incident.severity == severity_filter)
        if incident_status_filter:
            stmt = stmt.where(Incident.status == incident_status_filter)
        rows = (await db.execute(stmt)).scalars().all()
        headers = ["Incident ID", "Title", "Severity", "Status", "Created At"]
        data = [
            [str(r.id)[:8], r.title[:48], r.severity, r.status, r.created_at.isoformat()]
            for r in rows
        ]
        return headers, data, f"Total incidents: {len(rows)}"

    if report_type == "mitre_coverage":
        cov = await get_mitre_coverage(db, organization_id=organization_id)
        headers = ["Technique ID", "Name", "Tactic", "Covered", "Detections"]
        data = [
            [
                t["technique_id"],
                t["technique_name"][:40],
                t["tactic"],
                "Yes" if t["covered"] else "No",
                str(t["detection_count"]),
            ]
            for t in cov["techniques"]
        ]
        return (
            headers,
            data,
            f"MITRE ATT&CK v{cov['attack_version']} coverage: {cov['coverage_percent']}% ({cov['covered_techniques']}/{cov['total_techniques']})",
        )

    if report_type == "response_effectiveness":
        rows = (
            await db.execute(
                select(ResponseAction).where(ResponseAction.organization_id == organization_id)
            )
        ).scalars().all()
        headers = ["Action ID", "Action Type", "Status", "Output", "Created At"]
        data = [
            [
                str(r.id)[:8],
                r.action_type,
                r.status,
                (r.result_output or "N/A")[:45],
                r.created_at.isoformat(),
            ]
            for r in rows
        ]
        return headers, data, f"Total response actions: {len(rows)}"

    # daily_security, weekly_threat, monthly_security, malware_detection, ransomware_activity
    stmt = select(DetectionResult).where(DetectionResult.organization_id == organization_id)
    if severity_filter:
        stmt = stmt.where(DetectionResult.severity == severity_filter)
    if endpoint_filter:
        stmt = stmt.where(DetectionResult.endpoint_id == uuid.UUID(str(endpoint_filter)))
    if report_type == "malware_detection":
        stmt = stmt.where(DetectionResult.category.in_(["malware", "execution", "defense_evasion"]))
    elif report_type == "ransomware_activity":
        stmt = stmt.where(DetectionResult.category.in_(["ransomware_behavior", "impact"]))

    dets = (
        await db.execute(stmt.order_by(DetectionResult.risk_score.desc()).limit(200))
    ).scalars().all()
    open_alerts = (
        await db.execute(
            select(Alert).where(Alert.organization_id == organization_id, Alert.status == "open")
        )
    ).scalars().all()
    headers = ["Category", "Severity", "Risk", "Confidence", "Explanation"]
    data = [
        [
            d.category,
            d.severity,
            str(d.risk_score),
            f"{round(d.confidence * 100)}%",
            d.explanation[:65],
        ]
        for d in dets
    ]
    return headers, data, f"Detections: {len(dets)} | Open Alerts: {len(open_alerts)}"


def _write_csv(path: Path, headers: list[str], rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(headers)
        writer.writerows(rows)


def _write_pdf(
    path: Path, title: str, summary_line: str, headers: list[str], rows: list[list[str]]
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(path), pagesize=letter)
    styles = getSampleStyleSheet()
    elements = [
        Paragraph(f"<b>AegisEDR Security Report: {title}</b>", styles["Title"]),
        Spacer(1, 8),
        Paragraph(f"Generated (UTC): {datetime.now(UTC).isoformat()}", styles["Normal"]),
        Paragraph(summary_line, styles["Normal"]),
        Spacer(1, 14),
    ]
    table_data = [headers] + (rows if rows else [["No records matched filters"] + [""] * (len(headers) - 1)])
    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(tbl)
    doc.build(elements)


async def generate_report(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    actor_email: str,
    title: str,
    report_type: str,
    output_format: str,
    filters: dict[str, Any],
) -> Report:
    """Generate a real PDF or CSV report file on disk and persist Report metadata."""
    headers, rows, summary_line = await _collect_report_rows(
        db,
        organization_id=organization_id,
        report_type=report_type,
        filters=filters,
    )

    ext = "csv" if output_format == "csv" else "pdf"
    filename = f"report_{report_type}_{uuid.uuid4().hex[:10]}.{ext}"
    file_path = REPORTS_DIR / str(organization_id) / filename

    if ext == "csv":
        _write_csv(file_path, headers, rows)
    else:
        _write_pdf(file_path, title, summary_line, headers, rows)

    report = Report(
        organization_id=organization_id,
        created_by_user_id=actor_user_id,
        title=title.strip(),
        report_type=report_type,
        output_format=ext,
        status="completed",
        filters_json=filters,
        storage_uri=str(file_path),
    )
    db.add(report)
    await db.flush()

    await record_audit_event(
        db,
        action="report.generated",
        resource_type="report",
        resource_id=str(report.id),
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"report_type": report_type, "format": ext},
    )
    await db.commit()
    await db.refresh(report)
    return report
