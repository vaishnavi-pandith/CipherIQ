"""Tenant-scoped independent verification and durable job status."""

from collections.abc import Callable
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from fastapi import APIRouter, BackgroundTasks, Depends, Header, Query
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db, get_session_factory
from app.core.errors import AppError
from app.models.tables import ActionExecution, Job, VerificationResult
from app.schemas.common import JobAcceptedResponse, PaginatedResponse
from app.schemas.verification import (
    VerificationCreateRequest,
    VerificationReceiptRequest,
    VerificationResultResponse,
)
from app.verification.receipts import ingest_receipt
from app.verification.service import verify_job

router = APIRouter(tags=["verification"])


@router.post("/verification/receipts", status_code=202)
def submit_verification_receipt(
    body: VerificationReceiptRequest,
    auth: AuthContext = Depends(require_roles("endpoint")),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    ingest_receipt(db, token=body.token, auth=auth)
    return {"accepted": True}


def _run_job(
    factory: Callable[[], Session], tenant_id: UUID, job_id: UUID, correlation_id: str
) -> None:
    db = factory()
    try:
        verify_job(
            db, tenant_id=tenant_id, job_id=job_id, correlation_id=correlation_id
        )
    except Exception:
        db.rollback()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if job:
            job.status, job.error_code = "failed", "VERIFICATION_ERROR"
            db.commit()
    finally:
        db.close()


@router.post("/verification", status_code=202, response_model=JobAcceptedResponse)
def trigger_verification(
    body: VerificationCreateRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(
        default=None, alias="Idempotency-Key", max_length=128
    ),
    auth: AuthContext = Depends(require_roles("operator")),
    db: Session = Depends(get_db),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
) -> JobAcceptedResponse:
    if body.action_id is None or body.scope_id is not None:
        raise AppError(
            status_code=422, code="ACTION_REQUIRED", message="Provide an action_id only"
        )
    action = (
        db.query(ActionExecution)
        .filter_by(id=body.action_id, tenant_id=auth.tenant_id)
        .with_for_update()
        .first()
    )
    if action is None:
        raise AppError(
            status_code=404, code="ACTION_NOT_FOUND", message="Action not found"
        )
    if action.status != "completed":
        raise AppError(
            status_code=409,
            code="ACTION_NOT_COMPLETED",
            message="Action has not completed",
        )
    job_id = (
        uuid5(
            NAMESPACE_URL, f"cipheriq:verification:{auth.tenant_id}:{idempotency_key}"
        )
        if idempotency_key
        else uuid4()
    )
    existing = (
        db.query(Job)
        .filter_by(id=job_id, tenant_id=auth.tenant_id, kind="verification")
        .first()
    )
    if existing:
        prior = (
            db.query(VerificationResult)
            .filter_by(id=existing.resource_id, tenant_id=auth.tenant_id)
            .first()
        )
        if prior is None or prior.action_id != body.action_id:
            raise AppError(
                status_code=409,
                code="IDEMPOTENCY_CONFLICT",
                message="Idempotency key was used for another action",
            )
        return JobAcceptedResponse(
            job_id=existing.id,
            status=existing.status,
            status_url=f"/api/v1/jobs/{existing.id}",
        )
    attempts = (
        db.query(VerificationResult)
        .filter(
            VerificationResult.tenant_id == auth.tenant_id,
            VerificationResult.action_id == action.id,
            VerificationResult.verifier_actor != "baseline-snapshot",
        )
        .count()
    )
    if attempts >= 3:
        raise AppError(
            status_code=409,
            code="VERIFICATION_RETRY_LIMIT",
            message="Verification retry limit reached; escalate for review",
        )
    result = VerificationResult(
        id=uuid4(),
        tenant_id=auth.tenant_id,
        action_id=action.id,
        verdict="pending",
        before_state={},
        after_state={},
        evidence_ids=[],
        verifier_actor="verification-service",
    )
    job = Job(
        id=job_id,
        tenant_id=auth.tenant_id,
        kind="verification",
        status="queued",
        progress=0,
        attempts=0,
        idempotency_key=idempotency_key,
        resource_id=result.id,
    )
    db.add_all([result, job])
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = (
            db.query(Job)
            .filter_by(id=job_id, tenant_id=auth.tenant_id, kind="verification")
            .first()
        )
        prior = (
            db.query(VerificationResult)
            .filter_by(id=existing.resource_id, tenant_id=auth.tenant_id)
            .first()
            if existing
            else None
        )
        if not prior or prior.action_id != body.action_id:
            raise AppError(
                status_code=409,
                code="IDEMPOTENCY_CONFLICT",
                message="Idempotency key conflict",
            )
        return JobAcceptedResponse(
            job_id=job_id, status=existing.status, status_url=f"/api/v1/jobs/{job_id}"
        )
    background_tasks.add_task(
        _run_job, session_factory, auth.tenant_id, job_id, auth.request_id
    )
    return JobAcceptedResponse(
        job_id=job_id, status="queued", status_url=f"/api/v1/jobs/{job_id}"
    )


@router.get("/verification", response_model=PaginatedResponse[VerificationResultResponse])
def list_verifications(
    limit: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(
        require_roles("viewer", "analyst", "operator", "approver", "auditor", "admin")
    ),
    db: Session = Depends(get_db),
) -> PaginatedResponse[VerificationResultResponse]:
    """List persisted verification results (excluding internal baseline snapshots)."""
    query = db.query(VerificationResult).filter(
        VerificationResult.tenant_id == auth.tenant_id,
        VerificationResult.verifier_actor != "baseline-snapshot",
    )
    total = query.count()
    rows = query.order_by(VerificationResult.created_at.desc()).limit(limit).all()
    items = [
        VerificationResultResponse(
            id=r.id,
            action_id=r.action_id,
            verdict=r.verdict,
            before_state=r.before_state,
            after_state=r.after_state,
            evidence_ids=r.evidence_ids,
            verifier_actor=r.verifier_actor,
            created_at=r.created_at,
        )
        for r in rows
    ]
    return PaginatedResponse(items=items, next_cursor=None, total=total)


@router.get(
    "/verification/{verification_id}", response_model=VerificationResultResponse
)
def get_verification(
    verification_id: UUID,
    auth: AuthContext = Depends(
        require_roles("viewer", "analyst", "operator", "approver", "auditor", "admin")
    ),
    db: Session = Depends(get_db),
) -> VerificationResultResponse:
    result = (
        db.query(VerificationResult)
        .filter_by(id=verification_id, tenant_id=auth.tenant_id)
        .first()
    )
    if result is None or result.verifier_actor == "baseline-snapshot":
        raise AppError(
            status_code=404,
            code="VERIFICATION_NOT_FOUND",
            message="Verification not found",
        )
    return VerificationResultResponse(
        id=result.id,
        action_id=result.action_id,
        verdict=result.verdict,
        before_state=result.before_state,
        after_state=result.after_state,
        evidence_ids=result.evidence_ids,
        verifier_actor=result.verifier_actor,
        created_at=result.created_at,
    )
