"""Independent before/after verification schemas (Dev 2)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class VerificationCreateRequest(BaseModel):
    action_id: UUID | None = None
    scope_id: UUID | None = None


class VerificationResultResponse(BaseModel):
    id: UUID
    action_id: UUID
    verdict: str
    before_state: dict[str, Any] = Field(default_factory=dict)
    after_state: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    verifier_actor: str
    created_at: datetime


class VerificationReceiptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=8192)
