"""Security policies routes (Dev 2)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.policies.engine import PolicyEngine
from app.schemas.common import PaginatedResponse
from app.schemas.policy import PolicyActivateRequest, PolicyDraftRequest, PolicyResponse

router = APIRouter(tags=["policies"])
_engine = PolicyEngine()


@router.get("/policies", response_model=PaginatedResponse[PolicyResponse])
def list_policies(
    status: str | None = Query(default=None),
    subject: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(
        require_roles("viewer", "analyst", "operator", "auditor", "admin")
    ),
    db: Session = Depends(get_db),
) -> PaginatedResponse[PolicyResponse]:
    items, total = _engine.list_policies(
        db,
        auth=auth,
        status=status,
        subject=subject,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse(
        items=[PolicyResponse.model_validate(item, from_attributes=True) for item in items],
        next_cursor=str(offset + limit) if offset + limit < total else None,
        total=total,
    )


@router.post("/policies", status_code=201, response_model=PolicyResponse)
def create_policy_draft(
    body: PolicyDraftRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    policy = _engine.create_draft(
        db,
        auth=auth,
        body=body,
        idempotency_key=idempotency_key,
    )
    return PolicyResponse.model_validate(policy, from_attributes=True)


@router.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
def activate_policy(
    policy_id: UUID,
    body: PolicyActivateRequest,
    auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    policy = _engine.activate_policy(db, auth=auth, policy_id=policy_id, body=body)
    return PolicyResponse.model_validate(policy, from_attributes=True)
