"""Reporting and audit log schemas (Dev 3)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class ReportCreateRequest(BaseModel):
    scope_id: UUID
    format: str = Field(default="json", pattern="^(json|html|pdf)$")
    snapshot_label: str | None = Field(default=None, max_length=128)


class ReportResponse(BaseModel):
    id: UUID
    scope_id: UUID
    format: str
    status: str
    object_key: str | None = None
    object_sha256: str | None = None
    created_at: datetime


class AuditLogEntry(BaseModel):
    id: UUID
    actor_id: str
    action: str
    resource: str
    outcome: str
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
