"""AI/ML model lifecycle, evaluation, and drift monitoring routes."""

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AuthContext,
    require_permissions,
    require_super_admin,
)
from app.core.exceptions import AuthorizationError, NotFoundError
from app.db.session import get_db
from app.models.detection import AIModel
from app.models.endpoint import Endpoint
from app.schemas.detection import AIModelOut, TrainModelRequest
from app.services.ml_service import (
    compute_tenant_model_drift,
    deploy_model,
    evaluate_endpoint_with_active_model,
    rollback_to_model,
    train_new_model_version,
)

router = APIRouter(prefix="/ml", tags=["AI & Machine Learning"])


@router.get("/models", response_model=list[AIModelOut])
async def list_models(
    _ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> list[AIModelOut]:
    """List versioned Isolation Forest models and validation metrics."""
    rows = (
        await db.execute(select(AIModel).order_by(AIModel.created_at.desc()))
    ).scalars().all()
    return [AIModelOut.model_validate(r) for r in rows]


@router.post("/train", response_model=AIModelOut, status_code=status.HTTP_201_CREATED)
async def train_model(
    payload: TrainModelRequest,
    ctx: AuthContext = Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
) -> AIModelOut:
    """Train, validate, and version a new Isolation Forest model (super_admin)."""
    model = await train_new_model_version(
        db,
        name=payload.name,
        contamination=payload.contamination,
        auto_deploy=payload.auto_deploy,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        organization_id=ctx.organization.id,
    )
    return AIModelOut.model_validate(model)


@router.post("/models/{model_id}/deploy", response_model=AIModelOut)
async def deploy_model_version(
    model_id: uuid.UUID,
    ctx: AuthContext = Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
) -> AIModelOut:
    """Deploy a staged AI model version to active inference."""
    model = await deploy_model(
        db,
        model_id=model_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        organization_id=ctx.organization.id,
    )
    return AIModelOut.model_validate(model)


@router.post("/models/{model_id}/rollback", response_model=AIModelOut)
async def rollback_model_version(
    model_id: uuid.UUID,
    ctx: AuthContext = Depends(require_super_admin),
    db: AsyncSession = Depends(get_db),
) -> AIModelOut:
    """Roll back active AI inference to a previous model version."""
    model = await rollback_to_model(
        db,
        model_id=model_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        organization_id=ctx.organization.id,
    )
    return AIModelOut.model_validate(model)


@router.get("/drift")
async def get_model_drift(
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Inspect live behavioral feature distribution drift for the current tenant."""
    return await compute_tenant_model_drift(db, organization_id=ctx.organization.id)


@router.post("/evaluate-endpoint/{endpoint_id}")
async def evaluate_endpoint(
    endpoint_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permissions("detections:read")),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Run on-demand Isolation Forest feature extraction and scoring for an endpoint."""
    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    ).scalar_one_or_none()
    if endpoint is None:
        raise NotFoundError("Endpoint not found")
    if ctx.role_name != "super_admin" and endpoint.organization_id != ctx.organization.id:
        raise AuthorizationError("Cross-tenant endpoint evaluation denied")

    result = await evaluate_endpoint_with_active_model(db, endpoint_id=endpoint.id)
    if result is None:
        return {"status": "no_active_model"}
    return result
