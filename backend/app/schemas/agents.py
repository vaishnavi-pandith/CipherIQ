"""LangGraph agent runs and redacted event stream schemas (Dev 2)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class AgentRunCreateRequest(BaseModel):
    objective: str = Field(min_length=3, max_length=500)
    target_asset_ids: list[UUID] = Field(min_length=1)
    scope_id: UUID


class AgentRunAcceptedResponse(BaseModel):
    run_id: UUID
    status: str = "queued"
    status_url: str


class AgentRunDetailResponse(BaseModel):
    id: UUID
    scope_id: UUID
    objective: str
    target_asset_ids: list[UUID] = Field(default_factory=list)
    stage: str
    status: str
    evidence_ids: list[str] = Field(default_factory=list)
    plan_ids: list[UUID] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AgentRunCancelRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=300)


class AgentEventResponse(BaseModel):
    seq: int
    agent_name: str
    event_type: str
    tool_name: str | None = None
    status: str
    redacted_details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
