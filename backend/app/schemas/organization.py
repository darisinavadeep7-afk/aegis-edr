"""Organization schemas."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(min_length=2, max_length=100, pattern=r"^[a-z0-9-]+$")
    max_endpoints: int = Field(default=1000, ge=1, le=1000000)
    retention_days: int = Field(default=90, ge=7, le=3650)
    response_policy_mode: Literal[
        "monitor_only", "approval_required", "policy_authorized"
    ] = "monitor_only"


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    is_active: bool | None = None
    max_endpoints: int | None = Field(default=None, ge=1, le=1000000)
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    response_policy_mode: (
        Literal["monitor_only", "approval_required", "policy_authorized"] | None
    ) = None


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    max_endpoints: int
    retention_days: int
    response_policy_mode: str
    created_at: datetime
    updated_at: datetime
