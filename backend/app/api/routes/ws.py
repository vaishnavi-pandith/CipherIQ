"""Authenticated WebSocket stream for agent run events (Dev 2)."""

from uuid import UUID

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.auth.rbac import parse_auth_token
from app.core.errors import AppError

router = APIRouter(tags=["ws"])


@router.websocket("/ws/agents/{run_id}")
async def stream_agent_run(websocket: WebSocket, run_id: UUID) -> None:
    """Authenticate caller via query ?token= or Authorization Bearer before accepting."""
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

    if auth.role not in {"analyst", "admin"}:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    await websocket.send_json(
        {
            "event_type": "ws.connected",
            "run_id": str(run_id),
            "tenant_id": str(auth.tenant_id),
            "seq": 0,
        }
    )
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        return
