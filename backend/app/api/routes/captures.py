"""Captures, scans, jobs, and assets routes (Dev 1)."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, Header, Query, UploadFile

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import JobAcceptedResponse, JobStatusResponse, PaginatedResponse
from app.schemas.forensics import (
    AssetSummary,
    CaptureAcceptedResponse,
    CaptureResponse,
    ScanCreateRequest,
)

router = APIRouter(tags=["forensics"])


@router.post("/captures", status_code=202, response_model=CaptureAcceptedResponse)
async def upload_capture(
    scope_id: UUID = Form(...),
    file: UploadFile = File(...),
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> CaptureAcceptedResponse:
    """Stub capture upload endpoint frozen for Sprint 0 contract."""
    _ = (scope_id, file)
    capture_id = uuid4()
    job_id = uuid4()
    return CaptureAcceptedResponse(
        capture_id=capture_id,
        job_id=job_id,
        sha256="0" * 64,
        status="accepted",
        status_url=f"/api/v1/jobs/{job_id}",
    )


@router.get("/captures", response_model=PaginatedResponse[CaptureResponse])
def list_captures(
    status: str | None = Query(default=None, max_length=32),
    scope_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    _auth: AuthContext = Depends(require_roles("analyst", "auditor", "admin")),
) -> PaginatedResponse[CaptureResponse]:
    """Tenant-scoped capture metadata (hash, size, status); never packet payloads."""
    _ = (status, scope_id, limit, cursor)
    return PaginatedResponse(items=[], next_cursor=None, total=0)


@router.get("/captures/{capture_id}", response_model=CaptureResponse)
def get_capture(
    capture_id: UUID,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> CaptureResponse:
    raise AppError(
        status_code=404,
        code="CAPTURE_NOT_FOUND",
        message=f"Capture {capture_id} not found",
    )


@router.post("/scans", status_code=202, response_model=JobAcceptedResponse)
def create_scan(
    body: ScanCreateRequest,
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


@router.get("/jobs/{job_id}", response_model=JobStatusResponse)
def get_job_status(
    job_id: UUID,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> JobStatusResponse:
    return JobStatusResponse(
        id=job_id,
        kind="stub",
        status="queued",
        progress=0,
        updated_at=datetime.now(timezone.utc),
    )


@router.get("/assets", response_model=PaginatedResponse[AssetSummary])
def list_assets(
    kind: str | None = Query(default=None, max_length=64),
    criticality: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> PaginatedResponse[AssetSummary]:
    _ = (kind, criticality, limit, cursor)
    return PaginatedResponse(items=[], next_cursor=None, total=0)
