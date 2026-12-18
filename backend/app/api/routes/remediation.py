"""Remediation plans, approvals, and execution routes (Dev 2)."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.core.errors import AppError
from app.models.tables import ActionExecution, Approval, Job, RemediationPlan, VerificationResult
from app.policies.remediation import RemediationGateway
from app.schemas.common import JobAcceptedResponse, PaginatedResponse
from app.schemas.policy import (
    ApprovalDecisionRequest,
    ApprovalRecordResponse,
    PlanExecuteRequest,
    RemediationPlanCreateRequest,
    RemediationPlanResponse,
)

router = APIRouter(tags=["remediation"])
_gateway = RemediationGateway()


@router.post("/remediation/plans", status_code=202, response_model=JobAcceptedResponse)
def create_remediation_plan(
    body: RemediationPlanCreateRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
) -> JobAcceptedResponse:
    """Propose a scoped remediation plan with canonical plan_hash and pending approval."""
    plan, _approval = _gateway.create_plan(
        db,
        tenant_id=auth.tenant_id,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        finding_ids=body.finding_ids,
        target_asset_ids=body.target_asset_ids,
    )
    job = Job(
        id=uuid4(),
        tenant_id=auth.tenant_id,
        kind="remediation_plan",
        status="completed",
        progress=100,
        attempts=1,
        idempotency_key=idempotency_key,
        resource_id=plan.id,
    )
    db.add(job)
    db.commit()
    return JobAcceptedResponse(
        job_id=job.id,
        status="completed",
        status_url=f"/api/v1/remediation/plans/{plan.id}",
    )


def _to_plan_response(db: Session, tenant_id: UUID, plan: RemediationPlan) -> RemediationPlanResponse:
    effects = [
        f"{a.get('action_type')} -> {a.get('profile') or a.get('min_tls_version') or 'hardened'}"
        for a in plan.actions
    ]
    approval_id = (
        db.query(Approval.id)
        .filter(Approval.tenant_id == tenant_id, Approval.plan_id == plan.id)
        .order_by(Approval.created_at.desc())
        .scalar()
    )
    latest_action_id = (
        db.query(ActionExecution.id)
        .filter(ActionExecution.tenant_id == tenant_id, ActionExecution.plan_id == plan.id)
        .order_by(ActionExecution.created_at.desc())
        .scalar()
    )
    latest_verification_id = (
        db.query(VerificationResult.id)
        .filter(
            VerificationResult.tenant_id == tenant_id,
            VerificationResult.action_id == latest_action_id,
            VerificationResult.verifier_actor != "baseline-snapshot",
        )
        .order_by(VerificationResult.created_at.desc())
        .scalar()
        if latest_action_id is not None
        else None
    )
    return RemediationPlanResponse(
        id=plan.id,
        target_asset_ids=[UUID(x) for x in plan.target_asset_ids],
        finding_ids=[UUID(x) for x in plan.finding_ids],
        actions=list(plan.actions),
        expected_effects=effects,
        policy_version=plan.policy_version,
        plan_hash=plan.plan_hash,
        status=plan.status,
        expires_at=plan.expires_at,
        approval_id=approval_id,
        latest_action_id=latest_action_id,
        latest_verification_id=latest_verification_id,
    )


@router.get("/remediation/plans", response_model=PaginatedResponse[RemediationPlanResponse])
def list_remediation_plans(
    limit: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(require_roles("analyst", "operator", "approver", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[RemediationPlanResponse]:
    """List tenant-scoped remediation plans ordered newest first."""
    query = db.query(RemediationPlan).filter(RemediationPlan.tenant_id == auth.tenant_id)
    total = query.count()
    rows = query.order_by(RemediationPlan.created_at.desc()).limit(limit).all()
    return PaginatedResponse(
        items=[_to_plan_response(db, auth.tenant_id, p) for p in rows],
        next_cursor=None,
        total=total,
    )


@router.get("/remediation/plans/{plan_id}", response_model=RemediationPlanResponse)
def get_remediation_plan(
    plan_id: UUID,
    auth: AuthContext = Depends(require_roles("analyst", "operator", "approver", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> RemediationPlanResponse:
    """Return tenant-scoped remediation plan details and canonical plan_hash."""
    plan = _gateway.get_plan(db, tenant_id=auth.tenant_id, plan_id=plan_id)
    return _to_plan_response(db, auth.tenant_id, plan)


@router.post("/approvals/{approval_id}", response_model=ApprovalRecordResponse)
def decide_approval(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("approver")),
    db: Session = Depends(get_db),
) -> ApprovalRecordResponse:
    """Approve or deny a pending remediation plan (blocks self-approval, stale, or hash mismatch)."""
    approval = _gateway.decide_approval(
        db,
        auth=auth,
        approval_id=approval_id,
        body=body,
    )
    db.commit()
    db.refresh(approval)
    return ApprovalRecordResponse(
        id=approval.id,
        plan_id=approval.plan_id,
        plan_hash=approval.plan_hash,
        actor_id=approval.actor_id,
        decision=approval.decision,
        reason=approval.reason,
        expires_at=approval.expires_at,
        created_at=approval.created_at,
    )


@router.post("/remediation/plans/{plan_id}/execute", status_code=202, response_model=JobAcceptedResponse)
def execute_remediation_plan(
    plan_id: UUID,
    body: PlanExecuteRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("operator", "endpoint")),
    db: Session = Depends(get_db),
) -> JobAcceptedResponse:
    """Execute an approved remediation plan idempotently after revalidating hash and expiry."""
    idem = idempotency_key or f"exec:{plan_id}:{body.approval_id}:{body.plan_hash[:16]}"
    execution = _gateway.execute_plan(
        db,
        auth=auth,
        plan_id=plan_id,
        body=body,
        idempotency_key=idem,
    )
    job = Job(
        id=uuid4(),
        tenant_id=auth.tenant_id,
        kind="remediation_execute",
        status="completed",
        progress=100,
        attempts=1,
        idempotency_key=idem,
        resource_id=execution.id,
    )
    db.add(job)
    db.commit()
    return JobAcceptedResponse(
        job_id=job.id,
        status="completed",
        status_url=f"/api/v1/remediation/plans/{plan_id}",
    )
