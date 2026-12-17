"""Shared API envelope, pagination, and health schemas."""

from datetime import datetime
from typing import Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel, Field

T = TypeVar("T")


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str
    retryable: bool = False


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class JobAcceptedResponse(BaseModel):
    job_id: UUID
    status: str = "queued"
    status_url: str


class JobStatusResponse(BaseModel):
    id: UUID
    kind: str
    status: str
    progress: int = Field(ge=0, le=100)
    error_code: str | None = None
    resource_id: UUID | None = None
    updated_at: datetime


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = None


class HealthResponse(BaseModel):
    status: str
    version: str
    details: dict[str, str] = Field(default_factory=dict)
