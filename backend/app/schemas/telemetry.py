"""Pydantic schemas for telemetry event batch ingestion and SOC querying."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class ProcessPayload(BaseModel):
    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    process_name: str = Field(min_length=1, max_length=255)
    executable_path: str | None = None
    command_line: str | None = None
    username: str | None = Field(default=None, max_length=128)
    file_sha256: str | None = Field(default=None, max_length=64)
    cpu_percent: float = Field(default=0.0, ge=0.0)
    memory_percent: float = Field(default=0.0, ge=0.0)
    started_at: datetime | None = None
    ancestry: list[dict] = Field(default_factory=list)


class NetworkPayload(BaseModel):
    pid: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None, max_length=255)
    protocol: str = Field(min_length=2, max_length=16)
    local_address: str = Field(min_length=1, max_length=64)
    local_port: int = Field(ge=0, le=65535)
    remote_address: str | None = Field(default=None, max_length=64)
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    connection_state: str = Field(min_length=1, max_length=32)
    is_external: bool = False


class FilePayload(BaseModel):
    action: Literal["created", "modified", "deleted", "moved"]
    file_path: str = Field(min_length=1)
    previous_path: str | None = None
    file_sha256: str | None = Field(default=None, max_length=64)
    file_size_bytes: int | None = Field(default=None, ge=0)
    is_executable: bool = False


class TelemetryEventIn(BaseModel):
    event_type: Literal["process", "network", "file", "security"]
    severity: Literal["informational", "low", "medium", "high", "critical"] = "informational"
    source: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=8, max_length=64)
    occurred_at: datetime
    payload: dict = Field(default_factory=dict)


class EventBatchIn(BaseModel):
    events: list[TelemetryEventIn] = Field(min_length=1, max_length=500)


class EventBatchResultOut(BaseModel):
    accepted: int
    duplicates_skipped: int


class SecurityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    endpoint_id: uuid.UUID
    event_type: str
    severity: str
    source: str
    nonce: str
    occurred_at: datetime
    received_at: datetime
    payload: dict


class ProcessTelemetryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID
    pid: int
    ppid: int | None
    process_name: str
    executable_path: str | None
    command_line: str | None
    username: str | None
    file_sha256: str | None
    cpu_percent: float
    memory_percent: float
    started_at: datetime | None
    recorded_at: datetime


class NetworkTelemetryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID
    pid: int | None
    process_name: str | None
    protocol: str
    local_address: str
    local_port: int
    remote_address: str | None
    remote_port: int | None
    connection_state: str
    recorded_at: datetime


class FileTelemetryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID
    action: str
    file_path: str
    previous_path: str | None
    file_sha256: str | None
    file_size_bytes: int | None
    recorded_at: datetime
