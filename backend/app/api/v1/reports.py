"""Security report generation, listing, and PDF/CSV download routes."""

from datetime import datetime
from pathlib import Path
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permissions
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.reporting import Report
from app.services.reporting_service import generate_report

router = APIRouter(prefix="/reports", tags=["Reports"])

ReportType = Literal[
    "daily_security",
    "weekly_threat",
    "monthly_security",
    "endpoint_health",
    "incident_summary",
    "malware_detection",
    "ransomware_activity",
    "mitre_coverage",
    "response_effectiveness",
]


class ReportCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    report_type: ReportType
    output_format: Literal["pdf", "csv"] = "pdf"
    filters: dict = Field(default_factory=dict)


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    title: str
    report_type: str
    output_format: str
    status: str
    filters_json: dict
    created_at: datetime


@router.get("", response_model=list[ReportOut])
async def list_reports(
    ctx: AuthContext = Depends(require_permissions("reports:read")),
    db: AsyncSession = Depends(get_db),
) -> list[ReportOut]:
    rows = (
        await db.execute(
            select(Report)
            .where(Report.organization_id == ctx.organization.id)
            .order_by(Report.created_at.desc())
            .limit(100)
        )
    ).scalars().all()
    return [ReportOut.model_validate(r) for r in rows]


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
async def create_report(
    payload: ReportCreate,
    ctx: AuthContext = Depends(require_permissions("reports:write")),
    db: AsyncSession = Depends(get_db),
) -> ReportOut:
    report = await generate_report(
        db,
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        title=payload.title,
        report_type=payload.report_type,
        output_format=payload.output_format,
        filters=payload.filters,
    )
    return ReportOut.model_validate(report)


@router.get("/{report_id}/download")
async def download_report(
    report_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("reports:read")),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    report = (
        await db.execute(select(Report).where(Report.id == report_id))
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError("Report not found")
    if ctx.role_name != "super_admin" and report.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant report download denied")

    if not report.storage_uri or not Path(report.storage_uri).exists():
        raise NotFoundError("Generated report file not found")

    media_type = "text/csv" if report.output_format == "csv" else "application/pdf"
    filename = Path(report.storage_uri).name
    return FileResponse(path=report.storage_uri, media_type=media_type, filename=filename)
