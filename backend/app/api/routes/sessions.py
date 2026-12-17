"""Network sessions routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.core.errors import AppError
from app.models import NetworkSession
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import SessionDetail, SessionSummary

router = APIRouter(tags=["sessions"])


def _parse_offset_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return max(int(cursor), 0)
    except ValueError:
        return 0


@router.get("/sessions", response_model=PaginatedResponse[SessionSummary])
def list_sessions(
    capture_id: UUID | None = Query(default=None),
    asset_id: UUID | None = Query(default=None),
    protocol: str | None = Query(default=None, max_length=32),
    visibility: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[SessionSummary]:
    """Tenant-scoped session observations; stable sort by observed_at asc then id (timeline order)."""
    query = db.query(NetworkSession).filter_by(tenant_id=auth.tenant_id)
    if capture_id is not None:
        query = query.filter(NetworkSession.capture_id == capture_id)
    if asset_id is not None:
        query = query.filter(NetworkSession.asset_id == asset_id)
    if protocol is not None:
        query = query.filter(NetworkSession.protocol == protocol)
    if visibility is not None:
        query = query.filter(NetworkSession.visibility == visibility)

    total = query.count()
    offset = _parse_offset_cursor(cursor)
    rows = (
        query.order_by(NetworkSession.observed_at.asc(), NetworkSession.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
    items = [
        SessionSummary(
            id=s.id,
            capture_id=s.capture_id,
            asset_id=s.asset_id,
            stream_id=s.stream_id,
            src_ip=s.src_ip,
            dst_ip=s.dst_ip,
            dst_port=s.dst_port,
            protocol=s.protocol,
            visibility=s.visibility,
            observed_at=s.observed_at,
        )
        for s in rows
    ]
    return PaginatedResponse(items=items, next_cursor=next_cursor, total=total)


@router.get("/sessions/{session_id}", response_model=SessionDetail)
def get_session(
    session_id: UUID,
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
) -> SessionDetail:
    row = db.query(NetworkSession).filter_by(id=session_id, tenant_id=auth.tenant_id).first()
    if row is None:
        raise AppError(
            status_code=404,
            code="SESSION_NOT_FOUND",
            message=f"Session {session_id} not found",
        )
    pkt_nums = row.tls_fields.get("packet_numbers", [])
    locators = [f"capture:{row.capture_id}:stream:{row.stream_id}:packets:{len(pkt_nums)}"]
    return SessionDetail(
        id=row.id,
        capture_id=row.capture_id,
        asset_id=row.asset_id,
        stream_id=row.stream_id,
        src_ip=row.src_ip,
        dst_ip=row.dst_ip,
        dst_port=row.dst_port,
        protocol=row.protocol,
        visibility=row.visibility,
        observed_at=row.observed_at,
        tls_fields=row.tls_fields,
        evidence_locators=locators,
    )
