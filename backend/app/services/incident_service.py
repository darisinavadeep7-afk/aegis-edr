"""Incident management, alert correlation, evidence, investigation timeline, and export."""

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, NotFoundError
from app.models.detection import DetectionResult
from app.models.incident import Alert, Evidence, Incident
from app.models.response import ResponseAction
from app.services.audit_service import record_audit_event


async def get_authorized_incident(
    db: AsyncSession, *, incident_id: uuid.UUID, organization_id: uuid.UUID, is_super_admin: bool
) -> Incident:
    inc = (
        await db.execute(select(Incident).where(Incident.id == incident_id))
    ).scalar_one_or_none()
    if inc is None:
        raise NotFoundError("Incident not found")
    if not is_super_admin and inc.organization_id != organization_id:
        raise AuthorizationError("Cross-tenant incident access denied")
    return inc


async def create_incident(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    title: str,
    description: str,
    severity: str,
    alert_ids: list[uuid.UUID],
    assigned_user_id: uuid.UUID | None,
    root_cause_hypothesis: str | None,
    actor_user_id: uuid.UUID,
    actor_email: str,
    ip_address: str | None = None,
) -> Incident:
    inc = Incident(
        organization_id=organization_id,
        title=title.strip(),
        description=description.strip(),
        severity=severity,
        status="new",
        assigned_user_id=assigned_user_id,
        root_cause_hypothesis=root_cause_hypothesis,
        analyst_notes=[],
    )
    db.add(inc)
    await db.flush()

    if alert_ids:
        alerts = (
            await db.execute(
                select(Alert).where(
                    Alert.id.in_(alert_ids),
                    Alert.organization_id == organization_id,
                )
            )
        ).scalars().all()
        for a in alerts:
            a.incident_id = inc.id

    await record_audit_event(
        db,
        action="incident.created",
        resource_type="incident",
        resource_id=str(inc.id),
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        details={"severity": severity, "linked_alerts": len(alert_ids)},
    )
    await db.commit()
    await db.refresh(inc)
    return inc


async def correlate_open_alerts(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
) -> list[Incident]:
    """Group unlinked high/critical open alerts by endpoint into Incidents."""
    unlinked = (
        await db.execute(
            select(Alert).where(
                Alert.organization_id == organization_id,
                Alert.incident_id.is_(None),
                Alert.status.in_(["open", "acknowledged"]),
                Alert.severity.in_(["high", "critical"]),
            )
        )
    ).scalars().all()

    by_endpoint: dict[uuid.UUID, list[Alert]] = defaultdict(list)
    for alert in unlinked:
        by_endpoint[alert.endpoint_id].append(alert)

    created: list[Incident] = []
    for ep_id, ep_alerts in by_endpoint.items():
        if not ep_alerts:
            continue
        max_sev = (
            "critical" if any(a.severity == "critical" for a in ep_alerts) else "high"
        )
        inc = Incident(
            organization_id=organization_id,
            title=f"Correlated {max_sev.upper()} Activity on Endpoint {str(ep_id)[:8]}",
            description=f"Automatically correlated {len(ep_alerts)} high/critical alert(s): "
            + ", ".join({a.title for a in ep_alerts[:3]}),
            severity=max_sev,
            status="new",
            analyst_notes=[],
        )
        db.add(inc)
        await db.flush()
        for a in ep_alerts:
            a.incident_id = inc.id
        created.append(inc)

        await record_audit_event(
            db,
            action="incident.auto_correlated",
            resource_type="incident",
            resource_id=str(inc.id),
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            details={"endpoint_id": str(ep_id), "alert_count": len(ep_alerts)},
        )

    await db.commit()
    for inc in created:
        await db.refresh(inc)
    return created


async def build_incident_timeline(
    db: AsyncSession, *, incident: Incident
) -> list[dict[str, Any]]:
    """Construct chronological investigation timeline across alerts, evidence, notes, and actions."""
    timeline: list[dict[str, Any]] = [
        {
            "timestamp": incident.created_at.isoformat(),
            "type": "incident_created",
            "title": f"Incident created ({incident.severity})",
            "details": incident.description,
        }
    ]

    alerts = (
        await db.execute(select(Alert).where(Alert.incident_id == incident.id))
    ).scalars().all()
    det_ids = [a.detection_id for a in alerts if a.detection_id]
    detections_map: dict[uuid.UUID, DetectionResult] = {}
    if det_ids:
        dets = (
            await db.execute(select(DetectionResult).where(DetectionResult.id.in_(det_ids)))
        ).scalars().all()
        detections_map = {d.id: d for d in dets}

    for a in alerts:
        det = detections_map.get(a.detection_id) if a.detection_id else None
        timeline.append(
            {
                "timestamp": a.created_at.isoformat(),
                "type": "alert",
                "title": f"Alert: {a.title} (risk {a.risk_score}/100)",
                "details": det.explanation if det else f"Severity {a.severity}, status {a.status}",
            }
        )

    evidence_rows = (
        await db.execute(select(Evidence).where(Evidence.incident_id == incident.id))
    ).scalars().all()
    for ev in evidence_rows:
        timeline.append(
            {
                "timestamp": ev.created_at.isoformat(),
                "type": "evidence",
                "title": f"Evidence ({ev.evidence_type})",
                "details": ev.summary,
            }
        )

    actions = (
        await db.execute(select(ResponseAction).where(ResponseAction.incident_id == incident.id))
    ).scalars().all()
    for act in actions:
        timeline.append(
            {
                "timestamp": (act.executed_at or act.created_at).isoformat(),
                "type": "response_action",
                "title": f"Response: {act.action_type} [{act.status}]",
                "details": act.result_output or str(act.parameters),
            }
        )

    for note in incident.analyst_notes or []:
        timeline.append(
            {
                "timestamp": note.get("created_at", datetime.now(UTC).isoformat()),
                "type": "analyst_note",
                "title": f"Note by {note.get('author_email', 'analyst')}",
                "details": note.get("note", ""),
            }
        )

    timeline.sort(key=lambda item: item["timestamp"])
    return timeline
