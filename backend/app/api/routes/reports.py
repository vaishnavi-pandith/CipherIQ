"""Forensic reports routes (Dev 3)."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import JobAcceptedResponse
from app.schemas.reporting import ReportCreateRequest, ReportResponse

router = APIRouter(tags=["reports"])


@router.post("/reports", status_code=202, response_model=JobAcceptedResponse)
def generate_report(
    body: ReportCreateRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("auditor")),
) -> JobAcceptedResponse:
    _ = body
    job_id = uuid4()
    return JobAcceptedResponse(
        job_id=job_id,
        status="queued",
        status_url=f"/api/v1/jobs/{job_id}",
    )


@router.get("/reports/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: UUID,
    _auth: AuthContext = Depends(require_roles("auditor")),
) -> ReportResponse:
    raise AppError(
        status_code=404,
        code="REPORT_NOT_FOUND",
        message=f"Report {report_id} not found",
    )
