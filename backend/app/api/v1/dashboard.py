"""SOC dashboard summary endpoint returning real database metrics."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_context
from app.db.session import get_db
from app.models.audit import AuditLog
from app.models.detection import DetectionResult
from app.models.endpoint import Endpoint
from app.models.incident import Alert, Incident
from app.models.organization import Organization
from app.models.response import ResponseAction
from app.models.user import User

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
async def get_dashboard_summary(
    ctx: AuthContext = Depends(get_current_context),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return real tenant-scoped summary counts, severity distribution, and recent activity."""
    org_id = ctx.organization.id

    total_endpoints = (
        await db.execute(
            select(func.count()).select_from(Endpoint).where(Endpoint.organization_id == org_id)
        )
    ).scalar_one()
    online_endpoints = (
        await db.execute(
            select(func.count())
            .select_from(Endpoint)
            .where(Endpoint.organization_id == org_id, Endpoint.status == "online")
        )
    ).scalar_one()
    offline_endpoints = total_endpoints - online_endpoints

    critical_alerts = (
        await db.execute(
            select(func.count())
            .select_from(Alert)
            .where(
                Alert.organization_id == org_id,
                Alert.severity == "critical",
                Alert.status == "open",
            )
        )
    ).scalar_one()
    high_alerts = (
        await db.execute(
            select(func.count())
            .select_from(Alert)
            .where(
                Alert.organization_id == org_id,
                Alert.severity == "high",
                Alert.status == "open",
            )
        )
    ).scalar_one()
    open_incidents = (
        await db.execute(
            select(func.count())
            .select_from(Incident)
            .where(
                Incident.organization_id == org_id,
                Incident.status.in_(["new", "investigating", "contained"]),
            )
        )
    ).scalar_one()
    total_detections = (
        await db.execute(
            select(func.count())
            .select_from(DetectionResult)
            .where(DetectionResult.organization_id == org_id)
        )
    ).scalar_one()
    total_users = (
        await db.execute(
            select(func.count()).select_from(User).where(User.organization_id == org_id)
        )
    ).scalar_one()
    total_orgs = (
        (await db.execute(select(func.count()).select_from(Organization))).scalar_one()
        if ctx.role_name == "super_admin"
        else 1
    )

    # Threat severity distribution from DetectionResult
    sev_rows = (
        await db.execute(
            select(DetectionResult.severity, func.count())
            .where(DetectionResult.organization_id == org_id)
            .group_by(DetectionResult.severity)
        )
    ).all()
    severity_counts = {sev: count for sev, count in sev_rows}

    # Top detection categories
    cat_rows = (
        await db.execute(
            select(DetectionResult.category, func.count())
            .where(DetectionResult.organization_id == org_id)
            .group_by(DetectionResult.category)
        )
    ).all()
    category_counts = {cat: count for cat, count in cat_rows}

    recent_detections = (
        await db.execute(
            select(DetectionResult)
            .where(DetectionResult.organization_id == org_id)
            .order_by(DetectionResult.last_seen_at.desc())
            .limit(6)
        )
    ).scalars().all()

    recent_audit = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.organization_id == org_id)
            .order_by(AuditLog.created_at.desc())
            .limit(8)
        )
    ).scalars().all()

    recent_actions = (
        await db.execute(
            select(ResponseAction)
            .where(ResponseAction.organization_id == org_id)
            .order_by(ResponseAction.created_at.desc())
            .limit(5)
        )
    ).scalars().all()

    return {
        "organization": {
            "id": str(ctx.organization.id),
            "name": ctx.organization.name,
            "slug": ctx.organization.slug,
            "response_policy_mode": ctx.organization.response_policy_mode,
        },
        "metrics": {
            "total_endpoints": total_endpoints,
            "online_endpoints": online_endpoints,
            "offline_endpoints": offline_endpoints,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "open_incidents": open_incidents,
            "total_detections": total_detections,
            "total_users": total_users,
            "total_organizations": total_orgs,
        },
        "severity_distribution": [
            {"severity": s, "count": severity_counts.get(s, 0)}
            for s in ("critical", "high", "medium", "low", "informational")
        ],
        "top_categories": [
            {"category": cat, "count": cnt} for cat, cnt in category_counts.items()
        ],
        "recent_detections": [
            {
                "id": str(d.id),
                "endpoint_id": str(d.endpoint_id),
                "category": d.category,
                "severity": d.severity,
                "risk_score": d.risk_score,
                "confidence": d.confidence,
                "explanation": d.explanation,
                "last_seen_at": d.last_seen_at.isoformat(),
            }
            for d in recent_detections
        ],
        "recent_audit_events": [
            {
                "id": str(item.id),
                "action": item.action,
                "actor_email": item.actor_email,
                "outcome": item.outcome,
                "created_at": item.created_at.isoformat(),
            }
            for item in recent_audit
        ],
        "recent_response_actions": [
            {
                "id": str(act.id),
                "action_type": act.action_type,
                "status": act.status,
                "created_at": act.created_at.isoformat(),
            }
            for act in recent_actions
        ],
    }
