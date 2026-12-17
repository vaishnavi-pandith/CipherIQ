"""Redacted audit log routes (Dev 3)."""

from fastapi import APIRouter, Depends

from app.auth.rbac import AuthContext, require_roles
from app.schemas.common import PaginatedResponse
from app.schemas.reporting import AuditLogEntry

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=PaginatedResponse[AuditLogEntry])
def list_audit_logs(
    _auth: AuthContext = Depends(require_roles("auditor")),
) -> PaginatedResponse[AuditLogEntry]:
    return PaginatedResponse(items=[], next_cursor=None, total=0)
