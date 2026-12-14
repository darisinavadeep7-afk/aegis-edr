"""AI Security Assistant REST endpoints."""

import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions
from app.db.session import get_db
from app.services.ai_assistant_service import (
    analyze_security_context,
    summarize_incident_report,
)

router = APIRouter(prefix="/ai", tags=["AI Security Assistant"])


class AIAnalyzeRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    endpoint_id: uuid.UUID | None = None
    detection_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class AISummarizeIncidentRequest(BaseModel):
    incident_id: uuid.UUID


@router.post("/analyze")
async def ai_analyze(
    payload: AIAnalyzeRequest,
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Provide evidence-grounded security analysis without fabricating events or running actions."""
    return await analyze_security_context(
        db,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
        query=payload.query,
        endpoint_id=payload.endpoint_id,
        detection_id=payload.detection_id,
        incident_id=payload.incident_id,
    )


@router.post("/summarize-incident")
async def ai_summarize_incident(
    payload: AISummarizeIncidentRequest,
    ctx: AuthContext = Depends(require_permissions("incidents:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Summarize an incident strictly from persisted tenant evidence."""
    return await summarize_incident_report(
        db,
        incident_id=payload.incident_id,
        organization_id=ctx.organization.id,
        is_super_admin=(ctx.role_name == "super_admin"),
    )
