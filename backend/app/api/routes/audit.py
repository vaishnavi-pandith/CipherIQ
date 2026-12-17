"""Redacted audit log routes (Dev 3)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.core.interfaces import ObjectStore
from app.reporting.service import ReportingService, get_object_store
from app.schemas.common import PaginatedResponse
from app.schemas.reporting import AuditLogEntry

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=PaginatedResponse[AuditLogEntry])
def list_audit_logs(
    actor_id: str | None = Query(default=None, max_length=200),
    action: str | None = Query(default=None, max_length=128),
    outcome: str | None = Query(default=None, max_length=32),
    resource: str | None = Query(default=None, max_length=255),
    correlation_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("auditor")),
    db: Session = Depends(get_db),
    object_store: ObjectStore = Depends(get_object_store),
) -> PaginatedResponse[AuditLogEntry]:
    service = ReportingService(db, object_store)
    entries, next_cursor, total = service.list_audit_logs(
        tenant_id=auth.tenant_id,
        actor_id=actor_id,
        action=action,
        outcome=outcome,
        resource=resource,
        correlation_id=correlation_id,
        limit=limit,
        cursor=cursor,
    )
    return PaginatedResponse(
        items=[AuditLogEntry(**entry) for entry in entries],
        next_cursor=next_cursor,
        total=total,
    )
