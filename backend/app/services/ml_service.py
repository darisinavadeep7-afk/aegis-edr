"""AI model lifecycle management: training, validation, deployment, rollback, and drift monitoring."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import uuid

import numpy as np
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError
from app.ml.anomaly_detector import (
    BehavioralAnomalyDetector,
    compute_feature_drift,
    train_and_evaluate_isolation_forest,
)
from app.ml.features import extract_endpoint_features
from app.models.detection import AIModel
from app.models.endpoint import Endpoint
from app.services.audit_service import record_audit_event

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "model_artifacts"


async def get_active_ai_model(db: AsyncSession) -> AIModel | None:
    """Return the currently active Isolation Forest model record."""
    return (
        await db.execute(
            select(AIModel)
            .where(AIModel.status == "active")
            .order_by(AIModel.deployed_at.desc(), AIModel.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def train_new_model_version(
    db: AsyncSession,
    *,
    name: str = "aegis-isolation-forest",
    contamination: float = 0.03,
    auto_deploy: bool = False,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    organization_id: uuid.UUID | None = None,
) -> AIModel:
    """Train, validate, version, and persist a new Isolation Forest model artifact."""
    existing_count = len((await db.execute(select(AIModel))).scalars().all())
    version = f"1.{existing_count}.0"
    artifact_path = ARTIFACTS_DIR / f"{name}_v{version}_{uuid.uuid4().hex[:8]}.joblib"

    # Optionally include recent low-risk endpoint telemetry as additional baseline samples
    extra_samples: list[np.ndarray] = []
    endpoints = (
        await db.execute(select(Endpoint).where(Endpoint.risk_score < 20).limit(20))
    ).scalars().all()
    for ep in endpoints:
        _, vec, _ = await extract_endpoint_features(db, endpoint_id=ep.id, window_minutes=60)
        if np.sum(vec) > 0:
            extra_samples.append(vec[0])

    extra_arr = np.vstack(extra_samples) if extra_samples else None
    _detector, metrics = train_and_evaluate_isolation_forest(
        artifact_path=artifact_path,
        extra_normal_samples=extra_arr,
        contamination=contamination,
    )

    now = datetime.now(UTC)
    if auto_deploy:
        active_models = (
            await db.execute(select(AIModel).where(AIModel.status == "active"))
        ).scalars().all()
        for m in active_models:
            m.status = "retired"

    model_record = AIModel(
        name=name,
        version=version,
        algorithm="IsolationForest",
        status="active" if auto_deploy else "staged",
        metrics=metrics,
        artifact_path=str(artifact_path),
        deployed_at=now if auto_deploy else None,
    )
    db.add(model_record)
    await db.flush()

    if actor_user_id:
        await record_audit_event(
            db,
            action="ml_model.trained",
            resource_type="ai_model",
            resource_id=str(model_record.id),
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            details={"version": version, "auto_deploy": auto_deploy, "metrics": metrics},
        )
    await db.commit()
    await db.refresh(model_record)
    return model_record


async def deploy_model(
    db: AsyncSession,
    *,
    model_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    actor_email: str,
    organization_id: uuid.UUID,
) -> AIModel:
    """Promote a staged or retired model version to active."""
    target = (
        await db.execute(select(AIModel).where(AIModel.id == model_id))
    ).scalar_one_or_none()
    if target is None:
        raise NotFoundError("AI model version not found")
    if not target.artifact_path or not Path(target.artifact_path).exists():
        raise ConflictError("Model artifact file missing on disk")

    active_models = (
        await db.execute(select(AIModel).where(AIModel.status == "active"))
    ).scalars().all()
    for m in active_models:
        if m.id != target.id:
            m.status = "retired"

    target.status = "active"
    target.deployed_at = datetime.now(UTC)

    await record_audit_event(
        db,
        action="ml_model.deployed",
        resource_type="ai_model",
        resource_id=str(target.id),
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"version": target.version},
    )
    await db.commit()
    await db.refresh(target)
    return target


async def rollback_to_model(
    db: AsyncSession,
    *,
    model_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    actor_email: str,
    organization_id: uuid.UUID,
) -> AIModel:
    """Roll back active inference to a specified prior model version."""
    model = await deploy_model(
        db,
        model_id=model_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        organization_id=organization_id,
    )
    await record_audit_event(
        db,
        action="ml_model.rolled_back",
        resource_type="ai_model",
        resource_id=str(model.id),
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"version": model.version},
    )
    await db.commit()
    return model


async def evaluate_endpoint_with_active_model(
    db: AsyncSession, *, endpoint_id: uuid.UUID
) -> dict[str, Any] | None:
    """Run active Isolation Forest inference on an endpoint's recent behavioral window."""
    active_model = await get_active_ai_model(db)
    if active_model is None or not active_model.artifact_path:
        return None
    artifact = Path(active_model.artifact_path)
    if not artifact.exists():
        return None

    feature_dict, vector, baseline_meta = await extract_endpoint_features(
        db, endpoint_id=endpoint_id, window_minutes=60
    )
    detector = BehavioralAnomalyDetector.load(artifact)
    result = detector.score_vector(vector)
    result["model_id"] = str(active_model.id)
    result["model_version"] = active_model.version
    result["features"] = feature_dict
    result["baseline_meta"] = baseline_meta
    return result


async def compute_tenant_model_drift(
    db: AsyncSession, *, organization_id: uuid.UUID
) -> dict[str, Any]:
    """Compute live feature drift for an organization against the active model baseline."""
    active_model = await get_active_ai_model(db)
    if active_model is None or not active_model.artifact_path:
        return {"status": "no_active_model", "drift_detected": False}

    artifact = Path(active_model.artifact_path)
    if not artifact.exists():
        return {"status": "artifact_missing", "drift_detected": False}

    endpoints = (
        await db.execute(
            select(Endpoint).where(Endpoint.organization_id == organization_id).limit(50)
        )
    ).scalars().all()
    vectors = []
    for ep in endpoints:
        _, vec, _ = await extract_endpoint_features(db, endpoint_id=ep.id, window_minutes=60)
        vectors.append(vec[0])

    detector = BehavioralAnomalyDetector.load(artifact)
    arr = np.vstack(vectors) if vectors else np.empty((0, len(detector.feature_means)))
    drift = compute_feature_drift(detector, arr)
    return {
        "model_id": str(active_model.id),
        "model_version": active_model.version,
        **drift,
    }
