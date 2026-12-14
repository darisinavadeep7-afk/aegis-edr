"""Shared response schemas."""

from pydantic import BaseModel


class MessageResponse(BaseModel):
    message: str


class PaginatedResponse(BaseModel):
    total: int
    limit: int
    offset: int
