"""Forensics, captures, assets, sessions, and findings schemas (Dev 1)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class CaptureAcceptedResponse(BaseModel):
    capture_id: UUID
    job_id: UUID
    sha256: str
    status: str = "accepted"
    status_url: str


class CaptureResponse(BaseModel):
    id: UUID
    scope_id: UUID
    filename: str
    sha256: str
    size_bytes: int
    status: str
    visibility: str
    created_at: datetime


class ScanCreateRequest(BaseModel):
    asset_ids: list[UUID] = Field(min_length=1)
    scope_id: UUID
    profile: str = Field(default="smtp_tls_audit", max_length=64)


class AssetSummary(BaseModel):
    id: UUID
    kind: str
    hostname: str
    criticality: str
    confidentiality_years: int
    created_at: datetime


class SessionSummary(BaseModel):
    id: UUID
    capture_id: UUID
    asset_id: UUID | None = None
    stream_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    visibility: str
    observed_at: datetime


class SessionDetail(SessionSummary):
    tls_fields: dict[str, Any] = Field(default_factory=dict)
    evidence_locators: list[str] = Field(default_factory=list)


class FindingResponse(BaseModel):
    id: UUID
    asset_id: UUID | None = None
    session_id: UUID | None = None
    rule_id: str
    rule_version: str
    category: str
    severity: str
    status: str
    observed_at: datetime
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    visibility: str
    recommendation_ids: list[str] = Field(default_factory=list)
    unknown_reason: str | None = None
