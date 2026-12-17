"""Background runner for 6-agent LangGraph runs (Dev 2)."""

from __future__ import annotations

from collections.abc import Callable
from uuid import UUID

from sqlalchemy.orm import Session

from app.agents.supervisor import run_agent_workflow
from app.core.database import get_session_factory
from app.models.tables import AgentRun


def execute_agent_run_job(
    *,
    run_id: UUID,
    tenant_id: UUID,
    actor_id: str,
    correlation_id: str,
    session_factory: Callable[[], Session] | None = None,
) -> None:
    """Execute a queued AgentRun in the background using the provided session factory."""
    factory = session_factory or get_session_factory()
    db = factory()
    try:
        run = db.query(AgentRun).filter_by(id=run_id, tenant_id=tenant_id).first()
        if run is None or run.status == "cancelled":
            return
        run_agent_workflow(
            db,
            run=run,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )
    finally:
        db.close()
