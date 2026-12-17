"""Independent verification routes (Dev 2)."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import JobAcceptedResponse
from app.schemas.verification import VerificationCreateRequest, VerificationResultResponse

router = APIRouter(tags=["verification"])


@router.post("/verification", status_code=202, response_model=JobAcceptedResponse)
def trigger_verification(
    body: VerificationCreateRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("operator")),
) -> JobAcceptedResponse:
    _ = body
    job_id = uuid4()
    return JobAcceptedResponse(
        job_id=job_id,
        status="queued",
        status_url=f"/api/v1/jobs/{job_id}",
    )


@router.get("/verification/{verification_id}", response_model=VerificationResultResponse)
def get_verification(
    verification_id: UUID,
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> VerificationResultResponse:
    raise AppError(
        status_code=404,
        code="VERIFICATION_NOT_FOUND",
        message=f"Verification {verification_id} not found",
    )
