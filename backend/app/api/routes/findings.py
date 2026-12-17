"""Findings routes (Dev 1)."""

from uuid import UUID

from fastapi import APIRouter, Depends

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.forensics import FindingResponse

router = APIRouter(tags=["findings"])


@router.get("/findings", response_model=PaginatedResponse[FindingResponse])
def list_findings(
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> PaginatedResponse[FindingResponse]:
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
