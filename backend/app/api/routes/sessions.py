"""Network sessions routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import SessionDetail, SessionSummary

router = APIRouter(tags=["sessions"])


@router.get("/sessions", response_model=PaginatedResponse[SessionSummary])
def list_sessions(
    capture_id: UUID | None = Query(default=None),
    asset_id: UUID | None = Query(default=None),
    protocol: str | None = Query(default=None, max_length=32),
    visibility: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> PaginatedResponse[SessionSummary]:
    """Tenant-scoped session observations; stable sort by observed_at asc then id (timeline order)."""
    _ = (capture_id, asset_id, protocol, visibility, limit, cursor)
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
