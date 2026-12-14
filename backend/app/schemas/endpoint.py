"""Pydantic schemas for endpoint enrollment, heartbeats, and management."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class EndpointEnrollRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    os_name: str = Field(min_length=1, max_length=64)
    os_version: str = Field(min_length=1, max_length=128)
    architecture: str = Field(default="x86_64", max_length=32)
    agent_version: str = Field(default="0.2.0", max_length=32)
    ip_address: str | None = Field(default=None, max_length=64)
    tags: dict = Field(default_factory=dict)


class AgentConfigOut(BaseModel):
    heartbeat_interval_seconds: int = 30
    telemetry_interval_seconds: int = 15
    batch_size: int = 50
    monitored_paths: list[str] = Field(default_factory=list)
    is_isolated: bool = False


class EndpointEnrollResponse(BaseModel):
    endpoint_id: uuid.UUID
    organization_id: uuid.UUID
    credential_id: uuid.UUID
    agent_secret: str
    config: AgentConfigOut


class HeartbeatRequest(BaseModel):
    cpu_percent: float = Field(ge=0.0, le=100.0)
    memory_percent: float = Field(ge=0.0, le=100.0)
    disk_percent: float = Field(ge=0.0, le=100.0)
    logged_in_users: list[str] = Field(default_factory=list)
    agent_health: Literal["healthy", "degraded", "tamper_warning"] = "healthy"
    ip_address: str | None = Field(default=None, max_length=64)
    os_version: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=32)
    recorded_at: datetime | None = None


class HeartbeatOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    logged_in_users: list[str]
    agent_health: str
    recorded_at: datetime


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    hostname: str
    os_name: str
    os_version: str
    architecture: str
    agent_version: str
    ip_address: str | None
    status: str
    is_isolated: bool
    risk_score: int
    last_heartbeat_at: datetime | None
    tags: dict
    created_at: datetime
    updated_at: datetime


class EndpointDetailOut(EndpointOut):
    latest_heartbeat: HeartbeatOut | None = None
    active_credentials_count: int = 0
