"""Pydantic schemas for detections, rules, alerts, and AI models."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class DetectionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID | None
    name: str
    category: str
    severity: str
    mitre_tactic: str | None
    mitre_technique_id: str | None
    mitre_technique_name: str | None
    description: str
    rule_logic: dict
    is_enabled: bool
    created_at: datetime


class DetectionRuleUpdate(BaseModel):
    is_enabled: bool | None = None
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None


class DetectionResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID | None
    rule_id: uuid.UUID | None
    ai_model_id: uuid.UUID | None
    category: str
    severity: str
    risk_score: int
    confidence: float
    explanation: str
    evidence: dict
    recommended_action: str
    first_seen_at: datetime
    last_seen_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    endpoint_id: uuid.UUID
    detection_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    title: str
    severity: str
    risk_score: int
    status: str
    created_at: datetime
    updated_at: datetime


class AlertUpdate(BaseModel):
    status: Literal["open", "acknowledged", "investigating", "resolved", "false_positive"]


class AIModelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    version: str
    algorithm: str
    status: str
    metrics: dict
    deployed_at: datetime | None
    created_at: datetime


class TrainModelRequest(BaseModel):
    name: str = Field(default="aegis-isolation-forest", min_length=3, max_length=128)
    contamination: float = Field(default=0.03, ge=0.005, le=0.25)
    auto_deploy: bool = False
