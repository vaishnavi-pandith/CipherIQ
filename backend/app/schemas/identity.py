"""Identity, public key bundle, and endpoint telemetry schemas (Dev 2)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class IdentityEnrollRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    profile: str = Field(default="HYBRID_PQC_V1", max_length=64)
    public_bundle: dict[str, Any]
    proof_of_possession: str = Field(min_length=8)


class IdentityPublicBundleResponse(BaseModel):
    id: UUID
    email: str
    profile: str
    fingerprint: str
    public_bundle: dict[str, Any]
    key_epoch: int
    status: str
    created_at: datetime


class IdentityRotateRequest(BaseModel):
    public_bundle: dict[str, Any]
    proof_of_possession: str = Field(min_length=8)
    expected_version: int = Field(ge=1)


class IdentityRevokeRequest(BaseModel):
    key_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=3, max_length=255)
    expected_version: int = Field(ge=1)


class EndpointTelemetryRequest(BaseModel):
    dedup_id: str = Field(min_length=4, max_length=128)
    endpoint_id: str = Field(min_length=2, max_length=128)
    message_id: str = Field(min_length=2, max_length=128)
    profile: str
    outcome: str = Field(pattern="^(protected|verified|held|failed)$")
    policy_version: int = Field(ge=1)
    reason: str | None = None


class EndpointTelemetryResponse(BaseModel):
    accepted: bool
    dedup_id: str


class EndpointPolicySnapshotResponse(BaseModel):
    policy_version: int
    issued_at: datetime
    signature: str
    policies: list[dict[str, Any]] = Field(default_factory=list)
