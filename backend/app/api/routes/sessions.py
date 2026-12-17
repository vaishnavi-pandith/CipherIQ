"""Network sessions routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import SessionDetail, SessionSummary

router = APIRouter(tags=["sessions"])


@router.get("/sessions", response_model=PaginatedResponse[SessionSummary])
def list_sessions(
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> PaginatedResponse[SessionSummary]:
    return PaginatedResponse(items=[], next_cursor=None, total=0)


@router.get("/sessions/{session_id}", response_model=SessionDetail)
def get_session(
    session_id: UUID,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> SessionDetail:
    raise AppError(
        status_code=404,
        code="SESSION_NOT_FOUND",
        message=f"Session {session_id} not found",
    )
