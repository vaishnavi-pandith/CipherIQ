"""Agent runs routes (Dev 2)."""

from collections.abc import Callable
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Header, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db, get_session_factory
from app.core.errors import AppError
from app.forensics.ingest import _ensure_authorized_scope
from app.jobs.agent_jobs import execute_agent_run_job
from app.models.tables import AgentEvent, AgentRun, AuditLog
from app.schemas.agents import (
    AgentEventResponse,
    AgentRunAcceptedResponse,
    AgentRunCancelRequest,
    AgentRunCreateRequest,
    AgentRunDetailResponse,
)
from app.schemas.common import PaginatedResponse

router = APIRouter(tags=["agents"])


def _to_run_detail(run: AgentRun) -> AgentRunDetailResponse:
    budget = dict(run.budget or {})
    evidence_ids = [str(x) for x in budget.get("evidence_ids", [])]
    plan_ids = [UUID(x) for x in budget.get("plan_ids", [])]
    return AgentRunDetailResponse(
        id=run.id,
        scope_id=run.scope_id,
        objective=run.objective,
        target_asset_ids=[UUID(x) for x in (run.target_asset_ids or [])],
        stage=run.stage,
        status=run.status,
        evidence_ids=evidence_ids,
        plan_ids=plan_ids,
        budget=budget,
        created_at=run.created_at,
    )


@router.post("/agents/runs", status_code=202, response_model=AgentRunAcceptedResponse)
def start_agent_run(
    body: AgentRunCreateRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
) -> AgentRunAcceptedResponse:
    """Create and enqueue a 6-agent LangGraph run within an authorized scope."""
    _ensure_authorized_scope(
        db,
        tenant_id=auth.tenant_id,
        scope_id=body.scope_id,
        actor_id=auth.actor_id,
    )
    if idempotency_key:
        existing = (
            db.query(AgentRun)
            .filter(AgentRun.tenant_id == auth.tenant_id)
            .order_by(AgentRun.created_at.desc())
            .limit(20)
            .all()
        )
        for row in existing:
            if (row.budget or {}).get("idempotency_key") == idempotency_key:
                return AgentRunAcceptedResponse(
                    run_id=row.id,
                    status=row.status,
                    status_url=f"/api/v1/agents/runs/{row.id}",
                )

    run = AgentRun(
        id=uuid4(),
        tenant_id=auth.tenant_id,
        scope_id=body.scope_id,
        objective=body.objective,
        target_asset_ids=[str(a) for a in body.target_asset_ids],
        stage="Investigating",
        status="queued",
        budget={
            "max_tool_calls": 20,
            "max_retries": 2,
            "max_runtime_seconds": 300,
            "idempotency_key": idempotency_key,
        },
        revision=1,
    )
    db.add(run)
    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="agent.run_started",
            resource=f"agent_run:{run.id}",
            outcome="success",
            correlation_id=auth.request_id,
            details={"scope_id": str(body.scope_id), "objective": body.objective[:120]},
        )
    )
    db.commit()

    background_tasks.add_task(
        execute_agent_run_job,
        run_id=run.id,
        tenant_id=auth.tenant_id,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        session_factory=session_factory,
    )
    return AgentRunAcceptedResponse(
        run_id=run.id,
        status=run.status,
        status_url=f"/api/v1/agents/runs/{run.id}",
    )


@router.get("/agents/runs", response_model=PaginatedResponse[AgentRunDetailResponse])
def list_agent_runs(
    limit: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(require_roles("analyst", "approver", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AgentRunDetailResponse]:
    """List tenant-scoped agent runs ordered newest first."""
    query = db.query(AgentRun).filter(AgentRun.tenant_id == auth.tenant_id)
    total = query.count()
    rows = query.order_by(AgentRun.created_at.desc()).limit(limit).all()
    return PaginatedResponse(
        items=[_to_run_detail(r) for r in rows],
        next_cursor=None,
        total=total,
    )


@router.get("/agents/runs/{run_id}", response_model=AgentRunDetailResponse)
def get_agent_run(
    run_id: UUID,
    auth: AuthContext = Depends(require_roles("analyst", "approver", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> AgentRunDetailResponse:
    """Return tenant-scoped agent run details, stage, evidence IDs, and plan IDs."""
    run = (
        db.query(AgentRun)
        .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == run_id)
        .first()
    )
    if run is None:
        raise AppError(
            status_code=404,
            code="AGENT_RUN_NOT_FOUND",
            message=f"Agent run {run_id} not found",
        )
    return _to_run_detail(run)


@router.post("/agents/runs/{run_id}/cancel", response_model=AgentRunDetailResponse)
def cancel_agent_run(
    run_id: UUID,
    body: AgentRunCancelRequest,
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
) -> AgentRunDetailResponse:
    """Cancel an active or awaiting-approval agent run."""
    run = (
        db.query(AgentRun)
        .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == run_id)
        .first()
    )
    if run is None:
        raise AppError(
            status_code=404,
            code="AGENT_RUN_NOT_FOUND",
            message=f"Agent run {run_id} not found",
        )
    if run.status not in {"completed", "cancelled", "failed"}:
        run.status = "cancelled"
        run.stage = "Cancelled"
        last = (
            db.query(AgentEvent.seq)
            .filter(AgentEvent.run_id == run.id)
            .order_by(AgentEvent.seq.desc())
            .first()
        )
        seq = (last[0] + 1) if last else 1
        db.add(
            AgentEvent(
                id=uuid4(),
                tenant_id=auth.tenant_id,
                run_id=run.id,
                seq=seq,
                agent_name="Supervisor",
                event_type="agent.cancelled",
                tool_name=None,
                status="cancelled",
                redacted_details={"reason": body.reason, "actor_id": auth.actor_id},
            )
        )
        db.commit()
        db.refresh(run)
    return _to_run_detail(run)


@router.get("/agents/runs/{run_id}/events", response_model=PaginatedResponse[AgentEventResponse])
def list_agent_events(
    run_id: UUID,
    since_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    auth: AuthContext = Depends(require_roles("analyst", "approver", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AgentEventResponse]:
    """Replay monotonically ordered redacted agent events from since_seq."""
    run = (
        db.query(AgentRun)
        .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == run_id)
        .first()
    )
    if run is None:
        raise AppError(
            status_code=404,
            code="AGENT_RUN_NOT_FOUND",
            message=f"Agent run {run_id} not found",
        )
    query = (
        db.query(AgentEvent)
        .filter(
            AgentEvent.tenant_id == auth.tenant_id,
            AgentEvent.run_id == run_id,
            AgentEvent.seq > since_seq,
        )
        .order_by(AgentEvent.seq.asc())
    )
    total = query.count()
    rows = query.limit(limit).all()
    items = [
        AgentEventResponse(
            seq=r.seq,
            agent_name=r.agent_name,
            event_type=r.event_type,
            tool_name=r.tool_name,
            status=r.status,
            redacted_details=dict(r.redacted_details or {}),
            created_at=r.created_at,
        )
        for r in rows
    ]
    next_cursor = str(rows[-1].seq) if len(rows) < total and rows else None
    return PaginatedResponse(items=items, next_cursor=next_cursor, total=total)
