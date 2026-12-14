"""API v1 router aggregation."""

from fastapi import APIRouter, Depends

from app.api.v1 import (
    ai_assistant,
    alerts,
    api_keys,
    audit_logs,
    auth,
    dashboard,
    detections,
    endpoints,
    health,
    hunting,
    incidents,
    integrations,
    intel_mitre_network,
    malware_ransomware,
    ml,
    organizations,
    reports,
    response,
    telemetry,
    users,
)
from app.core.rate_limit import enforce_rate_limit

api_router = APIRouter(dependencies=[Depends(enforce_rate_limit)])
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(organizations.router)
api_router.include_router(users.router)
api_router.include_router(api_keys.router)
api_router.include_router(endpoints.router)
api_router.include_router(telemetry.router)
api_router.include_router(detections.router)
api_router.include_router(alerts.router)
api_router.include_router(hunting.router)
api_router.include_router(ml.router)
api_router.include_router(malware_ransomware.router)
api_router.include_router(intel_mitre_network.router)
api_router.include_router(incidents.router)
api_router.include_router(response.router)
api_router.include_router(ai_assistant.router)
api_router.include_router(reports.router)
api_router.include_router(integrations.router)
api_router.include_router(audit_logs.router)
api_router.include_router(dashboard.router)
