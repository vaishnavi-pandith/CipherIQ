"""Security policies routes (Dev 2)."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.policy import PolicyActivateRequest, PolicyDraftRequest, PolicyResponse

router = APIRouter(tags=["policies"])


@router.get("/policies", response_model=PaginatedResponse[PolicyResponse])
def list_policies(
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> PaginatedResponse[PolicyResponse]:
    return PaginatedResponse(items=[], next_cursor=None, total=0)


@router.post("/policies", status_code=201, response_model=PolicyResponse)
def create_policy_draft(
    body: PolicyDraftRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("admin")),
) -> PolicyResponse:
    return PolicyResponse(
        id=uuid4(),
        name=body.name,
        subject=body.subject,
        version=1,
        conditions=body.conditions,
        status="draft",
        created_at=datetime.now(timezone.utc),
    )


@router.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
def activate_policy(
    policy_id: UUID,
    body: PolicyActivateRequest,
    _auth: AuthContext = Depends(require_roles("admin")),
) -> PolicyResponse:
    _ = body
    raise AppError(
        status_code=404,
        code="POLICY_NOT_FOUND",
        message=f"Policy {policy_id} not found",
    )
