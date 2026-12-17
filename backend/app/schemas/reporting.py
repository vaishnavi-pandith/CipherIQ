"""Reporting and audit log schemas (Dev 3)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import JobAcceptedResponse


class ReportCreateRequest(BaseModel):
    scope_id: UUID
    format: str = Field(default="json", pattern="^(json|html|pdf)$")
    snapshot_label: str | None = Field(default=None, max_length=128)


class ReportAcceptedResponse(JobAcceptedResponse):
    report_id: UUID


class EvidenceManifestItem(BaseModel):
    evidence_id: str
    artifact_type: str
    sha256: str
    size_bytes: int
    timestamp: str | None = None
    storage_locator: str
    actor: str
    chain_of_custody: list[str] = Field(default_factory=list)


class ReportResponse(BaseModel):
    id: UUID
    scope_id: UUID
    format: str
    status: str
    object_key: str | None = None
    object_sha256: str | None = None
    created_at: datetime
    snapshot_label: str | None = None
    size_bytes: int | None = None
    renderer: str | None = None
    download_url: str | None = None
    evidence_manifest: list[EvidenceManifestItem] = Field(default_factory=list)
    snapshot_summary: dict[str, Any] = Field(default_factory=dict)


class AuditLogEntry(BaseModel):
    id: UUID
    actor_id: str
    action: str
    resource: str
    outcome: str
    correlation_id: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
