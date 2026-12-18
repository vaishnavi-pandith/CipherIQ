"""Policy, remediation plan, approval, and execution schemas (Dev 2)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class PolicyResponse(BaseModel):
    id: UUID
    name: str
    subject: str
    version: int
    conditions: dict[str, Any] = Field(default_factory=dict)
    status: str
    created_at: datetime


class PolicyDraftRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    subject: str = Field(min_length=2, max_length=128)
    conditions: dict[str, Any] = Field(default_factory=dict)


class PolicyActivateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    approval_id: UUID | None = None


class RemediationPlanCreateRequest(BaseModel):
    finding_ids: list[UUID] = Field(min_length=1)
    target_asset_ids: list[UUID] = Field(min_length=1)


class RemediationPlanResponse(BaseModel):
    id: UUID
    target_asset_ids: list[UUID] = Field(default_factory=list)
    finding_ids: list[UUID] = Field(default_factory=list)
    actions: list[dict[str, Any]] = Field(default_factory=list)
    expected_effects: list[str] = Field(default_factory=list)
    policy_version: int
    plan_hash: str
    status: str
    expires_at: datetime
    approval_id: UUID | None = None
    latest_action_id: UUID | None = None
    latest_verification_id: UUID | None = None


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approved|denied)$")
    plan_hash: str = Field(min_length=64, max_length=64)
    reason: str = Field(min_length=3, max_length=500)


class ApprovalRecordResponse(BaseModel):
    id: UUID
    plan_id: UUID
    plan_hash: str
    actor_id: str
    decision: str
    reason: str
    expires_at: datetime
    created_at: datetime


class PlanExecuteRequest(BaseModel):
    plan_hash: str = Field(min_length=64, max_length=64)
    approval_id: UUID
