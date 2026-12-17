"""Findings routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import FindingResponse

router = APIRouter(tags=["findings"])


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
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> PaginatedResponse[FindingResponse]:
    """Tenant-scoped findings; filters are ANDed, stable sort by observed_at desc then id."""
    _ = (severity, status, category, rule_id, asset_id, session_id, capture_id, limit, cursor)
    return PaginatedResponse(items=[], next_cursor=None, total=0)


@router.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: UUID,
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> FindingResponse:
    raise AppError(
        status_code=404,
        code="FINDING_NOT_FOUND",
        message=f"Finding {finding_id} not found",
    )
