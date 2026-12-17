"""Authenticated WebSocket stream for agent run events (Dev 2)."""

import asyncio
from collections.abc import Callable
from uuid import UUID

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, status
from sqlalchemy.orm import Session

from app.auth.rbac import parse_auth_token
from app.core.database import get_session_factory
from app.core.errors import AppError
from app.models.tables import AgentEvent, AgentRun

router = APIRouter(tags=["ws"])
TERMINAL_RUN_STATUSES = {"completed", "cancelled", "failed", "awaiting_approval"}


@router.websocket("/ws/agents/{run_id}")
async def stream_agent_run(
    websocket: WebSocket,
    run_id: UUID,
    factory: Callable[[], Session] = Depends(get_session_factory),
) -> None:
    """Authenticate caller, verify tenant ownership, replay from since_seq, and stream events."""
    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        auth = parse_auth_token(token)
    except AppError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    if auth.role not in {"analyst", "approver", "operator", "admin"}:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    since_seq = 0
    raw_seq = websocket.query_params.get("since_seq")
    if raw_seq is not None:
        try:
            since_seq = max(0, int(raw_seq))
        except ValueError:
            since_seq = 0

    db = factory()
    try:
        run = (
            db.query(AgentRun)
            .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == run_id)
            .first()
        )
        if run is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
    finally:
        db.close()

    await websocket.accept()
    await websocket.send_json(
        {
            "event_type": "ws.connected",
            "run_id": str(run_id),
            "tenant_id": str(auth.tenant_id),
            "seq": since_seq,
        }
    )

    last_seq = since_seq
    try:
        while True:
            db = factory()
            try:
                events = (
                    db.query(AgentEvent)
                    .filter(
                        AgentEvent.tenant_id == auth.tenant_id,
                        AgentEvent.run_id == run_id,
                        AgentEvent.seq > last_seq,
                    )
                    .order_by(AgentEvent.seq.asc())
                    .all()
                )
                for ev in events:
                    await websocket.send_json(
                        {
                            "seq": ev.seq,
                            "agent_name": ev.agent_name,
                            "event_type": ev.event_type,
                            "tool_name": ev.tool_name,
                            "status": ev.status,
                            "redacted_details": dict(ev.redacted_details or {}),
                            "created_at": ev.created_at.isoformat(),
                        }
                    )
                    last_seq = ev.seq
            finally:
                db.close()
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        return
