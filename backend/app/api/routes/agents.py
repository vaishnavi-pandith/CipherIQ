"""Agent runs routes (Dev 2)."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.agents import (
    AgentEventResponse,
    AgentRunAcceptedResponse,
    AgentRunCancelRequest,
    AgentRunCreateRequest,
    AgentRunDetailResponse,
)
from app.schemas.common import PaginatedResponse

router = APIRouter(tags=["agents"])


@router.post("/agents/runs", status_code=202, response_model=AgentRunAcceptedResponse)
def start_agent_run(
    body: AgentRunCreateRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> AgentRunAcceptedResponse:
    _ = body
    run_id = uuid4()
    return AgentRunAcceptedResponse(
        run_id=run_id,
        status="queued",
        status_url=f"/api/v1/agents/runs/{run_id}",
    )


@router.get("/agents/runs/{run_id}", response_model=AgentRunDetailResponse)
def get_agent_run(
    run_id: UUID,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> AgentRunDetailResponse:
    raise AppError(
        status_code=404,
        code="AGENT_RUN_NOT_FOUND",
        message=f"Agent run {run_id} not found",
    )


@router.post("/agents/runs/{run_id}/cancel", response_model=AgentRunDetailResponse)
def cancel_agent_run(
    run_id: UUID,
    body: AgentRunCancelRequest,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> AgentRunDetailResponse:
    _ = body
    raise AppError(
        status_code=404,
        code="AGENT_RUN_NOT_FOUND",
        message=f"Agent run {run_id} not found",
    )


@router.get("/agents/runs/{run_id}/events", response_model=PaginatedResponse[AgentEventResponse])
def list_agent_events(
    run_id: UUID,
    since_seq: int = 0,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> PaginatedResponse[AgentEventResponse]:
    _ = (run_id, since_seq)
    return PaginatedResponse(items=[], next_cursor=None, total=0)
