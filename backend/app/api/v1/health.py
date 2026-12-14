"""Health and readiness probe endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import get_db

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live")
async def liveness() -> dict:
    """Lightweight process liveness probe."""
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
    }


@router.get("")
@router.get("/ready")
async def readiness(db: AsyncSession = Depends(get_db)) -> dict:
    """Readiness probe verifying database connectivity."""
    await db.execute(text("SELECT 1"))
    settings = get_settings()
    return {
        "status": "ready",
        "service": settings.app_name,
        "version": settings.app_version,
        "database": "connected",
        "environment": settings.env,
    }
