"""Typed state for the 6-agent LangGraph orchestration workflow (Dev 2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID


@dataclass
class AgentGraphState:
    """State persisted across stages and checkpointed to PostgreSQL."""

    run_id: UUID
    tenant_id: UUID
    actor_id: str
    scope_id: UUID
    correlation_id: str
    objective: str
    target_asset_ids: list[UUID] = field(default_factory=list)
    stage: str = "Investigating"
    status: str = "running"
    evidence_ids: list[str] = field(default_factory=list)
    finding_ids: list[UUID] = field(default_factory=list)
    plan_ids: list[UUID] = field(default_factory=list)
    citations: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
