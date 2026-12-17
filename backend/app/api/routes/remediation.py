"""Remediation plans, approvals, and execution routes (Dev 2)."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import JobAcceptedResponse
from app.schemas.policy import (
    ApprovalDecisionRequest,
    ApprovalRecordResponse,
    PlanExecuteRequest,
    RemediationPlanCreateRequest,
    RemediationPlanResponse,
)

router = APIRouter(tags=["remediation"])


@router.post("/remediation/plans", status_code=202, response_model=JobAcceptedResponse)
def create_remediation_plan(
    body: RemediationPlanCreateRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> JobAcceptedResponse:
    _ = body
    job_id = uuid4()
    return JobAcceptedResponse(
        job_id=job_id,
        status="queued",
        status_url=f"/api/v1/jobs/{job_id}",
    )


@router.get("/remediation/plans/{plan_id}", response_model=RemediationPlanResponse)
def get_remediation_plan(
    plan_id: UUID,
    _auth: AuthContext = Depends(require_roles("operator", "approver")),
) -> RemediationPlanResponse:
    raise AppError(
        status_code=404,
        code="PLAN_NOT_FOUND",
        message=f"Remediation plan {plan_id} not found",
    )


@router.post("/approvals/{approval_id}", response_model=ApprovalRecordResponse)
def decide_approval(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("approver")),
) -> ApprovalRecordResponse:
    _ = body
    raise AppError(
        status_code=404,
        code="APPROVAL_NOT_FOUND",
        message=f"Approval {approval_id} not found",
    )


@router.post("/remediation/plans/{plan_id}/execute", status_code=202, response_model=JobAcceptedResponse)
def execute_remediation_plan(
    plan_id: UUID,
    body: PlanExecuteRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("operator", "endpoint")),
) -> JobAcceptedResponse:
    _ = (plan_id, body)
    job_id = uuid4()
    return JobAcceptedResponse(
        job_id=job_id,
        status="queued",
        status_url=f"/api/v1/jobs/{job_id}",
    )
