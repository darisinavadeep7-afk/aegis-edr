"""Hybrid threat scoring, DetectionResult & Alert persistence, and async event processing."""

from datetime import UTC, datetime, timedelta
import logging
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_session_factory
from app.models.detection import DetectionResult
from app.models.endpoint import Endpoint
from app.models.incident import Alert
from app.models.telemetry import SecurityEvent
from app.services.detection_rules_engine import RuleMatch, evaluate_rules_for_events
from app.services.ml_service import evaluate_endpoint_with_active_model
from app.services.search_service import index_events_to_opensearch

logger = logging.getLogger(__name__)


def score_to_severity(score: int) -> str:
    """Map 0-100 risk score into enterprise severity bands."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "informational"


async def score_and_persist_detections(
    db: AsyncSession,
    *,
    endpoint: Endpoint,
    rule_matches: list[RuleMatch],
    anomaly_eval: dict[str, Any] | None,
) -> list[DetectionResult]:
    """Combine deterministic rules and AI anomaly output into explainable detections & alerts."""
    created_detections: list[DetectionResult] = []
    now = datetime.now(UTC)

    ai_score = int(anomaly_eval["anomaly_score"]) if anomaly_eval else 0
    ai_is_outlier = bool(anomaly_eval and anomaly_eval.get("is_outlier"))
    ai_model_id = (
        uuid.UUID(anomaly_eval["model_id"])
        if anomaly_eval and anomaly_eval.get("model_id")
        else None
    )

    # 1. Process deterministic rule hits enriched with AI anomaly context
    for match in rule_matches:
        # Blend deterministic base_score with AI anomaly bonus (up to +18 when outlier)
        ai_bonus = min(18, round(ai_score * 0.2)) if ai_is_outlier else 0
        final_score = max(0, min(100, match.base_score + ai_bonus))
        severity = score_to_severity(final_score)
        confidence = round(
            min(0.99, match.confidence + (0.05 if ai_is_outlier else 0.0)), 2
        )

        explanation = match.explanation
        if ai_is_outlier and anomaly_eval:
            top_feats = ", ".join(
                f"{c['feature']}={c['value']} (z={c['z_score']})"
                for c in anomaly_eval.get("top_contributors", [])[:2]
            )
            explanation += f" AI behavioral baseline also flagged anomalous activity (AI score {ai_score}/100{': ' + top_feats if top_feats else ''})."

        evidence = {
            **match.evidence,
            "rule_name": match.rule.name,
            "ai_anomaly_score": ai_score if anomaly_eval else None,
            "ai_is_outlier": ai_is_outlier,
        }

        det = DetectionResult(
            organization_id=endpoint.organization_id,
            endpoint_id=endpoint.id,
            event_id=match.event.id,
            rule_id=match.rule.id,
            ai_model_id=ai_model_id,
            category=match.rule.category,
            severity=severity,
            risk_score=final_score,
            confidence=confidence,
            explanation=explanation,
            evidence=evidence,
            recommended_action=match.recommended_action,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(det)
        await db.flush()
        created_detections.append(det)

        if final_score >= 20:
            db.add(
                Alert(
                    organization_id=endpoint.organization_id,
                    endpoint_id=endpoint.id,
                    detection_id=det.id,
                    title=match.rule.name,
                    severity=severity,
                    risk_score=final_score,
                    status="open",
                )
            )

    # 2. Pure AI behavioral anomaly detection when no deterministic rule fired
    # Safety principle: never treat anomaly score alone as proof of malware; cap score at 65 and state uncertainty.
    if not rule_matches and ai_is_outlier and anomaly_eval and ai_score >= 55:
        capped_score = min(65, ai_score)
        severity = score_to_severity(capped_score)
        contributors = anomaly_eval.get("top_contributors", [])
        feat_summary = ", ".join(
            f"{c['feature']}={c['value']} (z={c['z_score']})" for c in contributors
        )
        explanation = (
            f"Statistical/Isolation Forest behavioral anomaly detected (score {ai_score}/100, capped at {capped_score}/100 without deterministic rule confirmation). "
            f"Note: Anomaly detection alone does not confirm malicious activity; analyst review recommended. "
            f"Top deviations: {feat_summary or 'multi-feature behavioral shift'}."
        )
        det = DetectionResult(
            organization_id=endpoint.organization_id,
            endpoint_id=endpoint.id,
            event_id=None,
            rule_id=None,
            ai_model_id=ai_model_id,
            category="behavioral_anomaly",
            severity=severity,
            risk_score=capped_score,
            confidence=round(min(0.75, float(anomaly_eval.get("confidence", 0.6))), 2),
            explanation=explanation,
            evidence={
                "model_version": anomaly_eval.get("model_version"),
                "raw_decision_score": anomaly_eval.get("raw_decision_score"),
                "top_contributors": contributors,
                "features": anomaly_eval.get("features"),
                "uncertainty_note": "No deterministic rule matched; behavioral deviation only.",
            },
            recommended_action="investigate_endpoint_baseline_deviation",
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(det)
        await db.flush()
        created_detections.append(det)

        db.add(
            Alert(
                organization_id=endpoint.organization_id,
                endpoint_id=endpoint.id,
                detection_id=det.id,
                title="Behavioral Anomaly Detected (AI Isolation Forest)",
                severity=severity,
                risk_score=capped_score,
                status="open",
            )
        )

    # Update endpoint risk_score from max open alert or recent 24h detection
    if created_detections:
        recent_cutoff = now - timedelta(hours=24)
        max_recent = (
            await db.execute(
                select(func.max(DetectionResult.risk_score)).where(
                    DetectionResult.endpoint_id == endpoint.id,
                    DetectionResult.created_at >= recent_cutoff,
                )
            )
        ).scalar_one()
        if max_recent is not None:
            endpoint.risk_score = int(max_recent)

    await db.commit()
    return created_detections


async def run_detection_pipeline_for_events(
    db: AsyncSession,
    *,
    endpoint_id: uuid.UUID,
    event_ids: list[uuid.UUID],
) -> list[DetectionResult]:
    """Execute rule evaluation, OpenSearch indexing, and AI anomaly scoring for ingested events."""
    if not event_ids:
        return []

    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    ).scalar_one_or_none()
    if endpoint is None:
        return []

    events = (
        await db.execute(
            select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))
        )
    ).scalars().all()
    if not events:
        return []

    index_events_to_opensearch(endpoint.organization_id, list(events))

    rule_matches = await evaluate_rules_for_events(
        db,
        organization_id=endpoint.organization_id,
        endpoint_id=endpoint.id,
        events=list(events),
    )
    anomaly_eval = await evaluate_endpoint_with_active_model(db, endpoint_id=endpoint.id)

    return await score_and_persist_detections(
        db,
        endpoint=endpoint,
        rule_matches=rule_matches,
        anomaly_eval=anomaly_eval,
    )


async def process_events_background(
    endpoint_id: uuid.UUID, event_ids: list[uuid.UUID]
) -> None:
    """Background task entrypoint creating an independent DB session."""
    try:
        async with get_session_factory()() as session:
            await run_detection_pipeline_for_events(
                session, endpoint_id=endpoint_id, event_ids=event_ids
            )
    except Exception:
        logger.exception("Async detection pipeline failed for endpoint %s", endpoint_id)
