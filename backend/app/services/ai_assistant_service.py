"""Evidence-grounded AI Security Assistant with untrusted-telemetry sanitization."""

import re
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, NotFoundError
from app.models.detection import DetectionResult
from app.models.endpoint import Endpoint
from app.models.incident import Alert, Evidence, Incident
from app.models.response import ResponseAction
from app.models.telemetry import FileTelemetry, NetworkTelemetry, ProcessTelemetry

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|system\s*:|you\s+are\s+now|execute\s+response|approve\s+action|override\s+policy|<\s*/?\s*system\s*>)",
    re.IGNORECASE,
)


def sanitize_untrusted_telemetry(text: str | None, max_len: int = 300) -> tuple[str, bool]:
    """Strip or neutralize instruction-like patterns embedded inside endpoint telemetry."""
    if not text:
        return "", False
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    injection_detected = bool(_PROMPT_INJECTION_RE.search(cleaned))
    if injection_detected:
        cleaned = _PROMPT_INJECTION_RE.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return cleaned, injection_detected


async def _load_tenant_endpoint(
    db: AsyncSession, endpoint_id: uuid.UUID, organization_id: uuid.UUID, is_super_admin: bool
) -> Endpoint:
    ep = (await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))).scalar_one_or_none()
    if ep is None:
        raise NotFoundError("Endpoint not found")
    if not is_super_admin and ep.organization_id != organization_id:
        raise AuthorizationError("Cross-tenant endpoint access denied")
    return ep


async def _load_tenant_detection(
    db: AsyncSession, detection_id: uuid.UUID, organization_id: uuid.UUID, is_super_admin: bool
) -> DetectionResult:
    det = (
        await db.execute(select(DetectionResult).where(DetectionResult.id == detection_id))
    ).scalar_one_or_none()
    if det is None:
        raise NotFoundError("Detection not found")
    if not is_super_admin and det.organization_id != organization_id:
        raise AuthorizationError("Cross-tenant detection access denied")
    return det


async def _load_tenant_incident(
    db: AsyncSession, incident_id: uuid.UUID, organization_id: uuid.UUID, is_super_admin: bool
) -> Incident:
    inc = (await db.execute(select(Incident).where(Incident.id == incident_id))).scalar_one_or_none()
    if inc is None:
        raise NotFoundError("Incident not found")
    if not is_super_admin and inc.organization_id != organization_id:
        raise AuthorizationError("Cross-tenant incident access denied")
    return inc


async def analyze_security_context(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    is_super_admin: bool,
    query: str,
    endpoint_id: uuid.UUID | None = None,
    detection_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Synthesize an evidence-grounded SOC analysis without inventing events or auto-executing actions."""
    evidence_citations: list[dict[str, Any]] = []
    mitre_mappings: list[dict[str, str]] = []
    investigation_steps: list[str] = []
    recommended_containment: list[str] = []
    uncertainty_notes: list[str] = []
    untrusted_injection_flagged = False

    sections: list[str] = []

    if detection_id is not None:
        det = await _load_tenant_detection(db, detection_id, organization_id, is_super_admin)
        clean_expl, inj1 = sanitize_untrusted_telemetry(det.explanation, max_len=500)
        untrusted_injection_flagged = untrusted_injection_flagged or inj1
        sections.append(
            f"Detection {det.id} ({det.severity.upper()}, risk score {det.risk_score}/100, confidence {round(det.confidence * 100)}%): {clean_expl}"
        )
        evidence_citations.append(
            {
                "type": "detection",
                "id": str(det.id),
                "category": det.category,
                "risk_score": det.risk_score,
            }
        )
        ev = det.evidence or {}
        if ev.get("mitre_technique_id"):
            mitre_mappings.append(
                {
                    "technique_id": str(ev["mitre_technique_id"]),
                    "technique_name": str(ev.get("mitre_technique_name") or ""),
                    "tactic": str(ev.get("mitre_tactic") or ""),
                }
            )
        if det.category == "behavioral_anomaly":
            uncertainty_notes.append(
                "This detection is based on statistical/Isolation Forest deviation without deterministic rule confirmation; treat as suspicious rather than confirmed compromise."
            )
        recommended_containment.append(
            f"Recommended action from detection engine (requires human approval): {det.recommended_action}"
        )
        if endpoint_id is None:
            endpoint_id = det.endpoint_id

    if incident_id is not None:
        inc = await _load_tenant_incident(db, incident_id, organization_id, is_super_admin)
        clean_desc, inj_inc = sanitize_untrusted_telemetry(inc.description, max_len=400)
        untrusted_injection_flagged = untrusted_injection_flagged or inj_inc
        sections.append(
            f"Incident {inc.id} ('{inc.title}', status={inc.status}, severity={inc.severity}): {clean_desc or 'No description provided.'}"
        )
        evidence_citations.append({"type": "incident", "id": str(inc.id), "status": inc.status})

    if endpoint_id is not None:
        ep = await _load_tenant_endpoint(db, endpoint_id, organization_id, is_super_admin)
        procs = (
            await db.execute(
                select(ProcessTelemetry)
                .where(ProcessTelemetry.endpoint_id == ep.id)
                .order_by(ProcessTelemetry.recorded_at.desc())
                .limit(10)
            )
        ).scalars().all()
        nets = (
            await db.execute(
                select(NetworkTelemetry)
                .where(NetworkTelemetry.endpoint_id == ep.id)
                .order_by(NetworkTelemetry.recorded_at.desc())
                .limit(10)
            )
        ).scalars().all()
        files = (
            await db.execute(
                select(FileTelemetry)
                .where(FileTelemetry.endpoint_id == ep.id)
                .order_by(FileTelemetry.recorded_at.desc())
                .limit(10)
            )
        ).scalars().all()

        proc_summaries = []
        for p in procs[:5]:
            cmd, inj_p = sanitize_untrusted_telemetry(p.command_line, max_len=160)
            untrusted_injection_flagged = untrusted_injection_flagged or inj_p
            proc_summaries.append(f"{p.process_name}(pid={p.pid}, cmd='{cmd}')")

        sections.append(
            f"Endpoint '{ep.hostname}' ({ep.os_name} {ep.os_version}, status={ep.status}, risk={ep.risk_score}/100): "
            f"observed {len(procs)} recent process record(s), {len(nets)} network record(s), and {len(files)} file record(s)."
        )
        if proc_summaries:
            sections.append("Recent processes (untrusted telemetry sanitized): " + "; ".join(proc_summaries))
        evidence_citations.append(
            {
                "type": "endpoint",
                "id": str(ep.id),
                "hostname": ep.hostname,
                "risk_score": ep.risk_score,
            }
        )
        if not procs and not nets and not files:
            uncertainty_notes.append(
                f"No process, network, or file telemetry has been recorded yet for endpoint '{ep.hostname}'."
            )

    # Tenant-wide fallback context if no specific entity was supplied
    if not evidence_citations:
        top_dets = (
            await db.execute(
                select(DetectionResult)
                .where(DetectionResult.organization_id == organization_id)
                .order_by(DetectionResult.risk_score.desc(), DetectionResult.last_seen_at.desc())
                .limit(5)
            )
        ).scalars().all()
        open_alerts = (
            await db.execute(
                select(Alert)
                .where(Alert.organization_id == organization_id, Alert.status == "open")
                .limit(10)
            )
        ).scalars().all()

        if not top_dets and not open_alerts:
            sections.append(
                "No active detections or open alerts were found in this tenant's database for the requested query."
            )
            uncertainty_notes.append(
                "Insufficient security event evidence to indicate any active threat."
            )
        else:
            sections.append(
                f"Tenant posture overview for query '{query.strip()[:120]}': {len(open_alerts)} open alert(s) and {len(top_dets)} recent detection(s)."
            )
            for d in top_dets:
                clean_d, inj_d = sanitize_untrusted_telemetry(d.explanation, max_len=200)
                untrusted_injection_flagged = untrusted_injection_flagged or inj_d
                evidence_citations.append(
                    {
                        "type": "detection",
                        "id": str(d.id),
                        "category": d.category,
                        "risk_score": d.risk_score,
                        "summary": clean_d,
                    }
                )

    if untrusted_injection_flagged:
        uncertainty_notes.append(
            "Prompt-injection patterns detected inside untrusted endpoint telemetry were neutralized and ignored."
        )

    if not uncertainty_notes:
        uncertainty_notes.append(
            "Findings reflect recorded telemetry only; confirm parent process context and user intent before disruptive containment."
        )

    investigation_steps.extend(
        [
            "Verify parent-child process ancestry and signed binary hash on the affected endpoint.",
            "Correlate outbound network connections against Threat Intelligence indicators.",
            "Check persistence locations (Run keys, scheduled tasks, systemd/cron) around event timestamps.",
        ]
    )
    if not recommended_containment:
        recommended_containment.append(
            "No automated containment has been triggered. Submit an approval-gated action in Response Center only after analyst verification."
        )

    return {
        "analysis": "\n\n".join(sections),
        "evidence_citations": evidence_citations,
        "mitre_mappings": mitre_mappings,
        "investigation_steps": investigation_steps,
        "recommended_containment": recommended_containment,
        "uncertainty_notes": uncertainty_notes,
        "untrusted_telemetry_sanitized": untrusted_injection_flagged,
        "human_authorization_required": True,
    }


async def summarize_incident_report(
    db: AsyncSession,
    *,
    incident_id: uuid.UUID,
    organization_id: uuid.UUID,
    is_super_admin: bool,
) -> dict[str, Any]:
    """Generate a structured, evidence-grounded incident summary."""
    inc = await _load_tenant_incident(db, incident_id, organization_id, is_super_admin)

    alerts = (
        await db.execute(select(Alert).where(Alert.incident_id == inc.id))
    ).scalars().all()
    evidence_rows = (
        await db.execute(select(Evidence).where(Evidence.incident_id == inc.id))
    ).scalars().all()
    actions = (
        await db.execute(select(ResponseAction).where(ResponseAction.incident_id == inc.id))
    ).scalars().all()

    injection_seen = False
    clean_desc, inj0 = sanitize_untrusted_telemetry(inc.description, max_len=600)
    injection_seen = injection_seen or inj0

    alert_items = []
    for a in alerts:
        t_clean, inj_a = sanitize_untrusted_telemetry(a.title, max_len=200)
        injection_seen = injection_seen or inj_a
        alert_items.append(
            {
                "id": str(a.id),
                "title": t_clean,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
            }
        )

    uncertainty = []
    if not alerts and not evidence_rows:
        uncertainty.append(
            "This incident currently has zero linked alerts or forensic evidence items; root cause cannot yet be confirmed."
        )
    if inc.status == "new":
        uncertainty.append("Investigation is in initial triage ('new'); attack confirmation is pending.")
    if injection_seen:
        uncertainty.append("Instruction-like strings in untrusted telemetry were sanitized.")

    summary_text = (
        f"Incident '{inc.title}' (ID: {inc.id}) is currently '{inc.status}' with '{inc.severity}' severity. "
        f"It links {len(alerts)} alert(s), {len(evidence_rows)} evidence artifact(s), and {len(actions)} response action(s). "
        f"Description: {clean_desc or 'N/A'}."
    )

    return {
        "incident_id": str(inc.id),
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "summary": summary_text,
        "linked_alerts": alert_items,
        "evidence_count": len(evidence_rows),
        "response_actions_count": len(actions),
        "root_cause_hypothesis": inc.root_cause_hypothesis or "Pending analyst determination",
        "uncertainty_notes": uncertainty,
        "human_authorization_required": True,
    }
