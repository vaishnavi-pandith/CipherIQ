"""Findings routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.core.errors import AppError
from app.models import Finding, NetworkSession
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import FindingResponse

router = APIRouter(tags=["findings"])


def _parse_offset_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return max(int(cursor), 0)
    except ValueError:
        return 0


def _to_response(row: Finding) -> FindingResponse:
    return FindingResponse(
        id=row.id,
        asset_id=row.asset_id,
        session_id=row.session_id,
        rule_id=row.rule_id,
        rule_version=row.rule_version,
        category=row.category,
        severity=row.severity,
        status=row.status,
        observed_at=row.observed_at,
        evidence_ids=list(row.evidence_ids or []),
        confidence=row.confidence,
        visibility=row.visibility,
        recommendation_ids=list(row.recommendation_ids or []),
        unknown_reason=(row.details or {}).get("unknown_reason"),
    )


@router.get("/findings", response_model=PaginatedResponse[FindingResponse])
def list_findings(
    severity: str | None = Query(default=None, max_length=16),
    status: str | None = Query(default=None, max_length=32),
    category: str | None = Query(default=None, max_length=64),
    rule_id: str | None = Query(default=None, max_length=64),
    asset_id: UUID | None = Query(default=None),
    session_id: UUID | None = Query(default=None),
    capture_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[FindingResponse]:
    """Tenant-scoped findings; filters are ANDed, stable sort by observed_at desc then id."""
    query = db.query(Finding).filter_by(tenant_id=auth.tenant_id)
    if severity is not None:
        query = query.filter(Finding.severity == severity)
    if status is not None:
        query = query.filter(Finding.status == status)
    if category is not None:
        query = query.filter(Finding.category == category)
    if rule_id is not None:
        query = query.filter(Finding.rule_id == rule_id)
    if asset_id is not None:
        query = query.filter(Finding.asset_id == asset_id)
    if session_id is not None:
        query = query.filter(Finding.session_id == session_id)
    if capture_id is not None:
        session_subq = db.query(NetworkSession.id).filter_by(
            tenant_id=auth.tenant_id, capture_id=capture_id
        )
        query = query.filter(Finding.session_id.in_(session_subq))

    total = query.count()
    offset = _parse_offset_cursor(cursor)
    rows = (
        query.order_by(Finding.observed_at.desc(), Finding.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
    items = [_to_response(r) for r in rows]
    return PaginatedResponse(items=items, next_cursor=next_cursor, total=total)


@router.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: UUID,
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> FindingResponse:
    row = db.query(Finding).filter_by(id=finding_id, tenant_id=auth.tenant_id).first()
    if row is None:
        raise AppError(
            status_code=404,
            code="FINDING_NOT_FOUND",
            message=f"Finding {finding_id} not found",
        )
    return _to_response(row)
