"""Captures, scans, jobs, and assets routes (Dev 1)."""

from collections.abc import Callable
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Header, Query, UploadFile
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db, get_session_factory
from app.core.errors import AppError
from app.core.interfaces import ObjectStore
from app.forensics.ingest import DefaultForensicsService, get_object_store
from app.jobs.forensics_jobs import process_capture_job
from app.jobs.probe_jobs import run_active_probe_job
from app.models import Asset, AuditLog, Capture, Job
from app.schemas.common import JobAcceptedResponse, JobStatusResponse, PaginatedResponse
from app.schemas.forensics import (
    AssetSummary,
    CaptureAcceptedResponse,
    CaptureResponse,
    ScanCreateRequest,
)

router = APIRouter(tags=["forensics"])


def _parse_offset_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        offset = int(cursor)
        return max(offset, 0)
    except ValueError:
        return 0


@router.post("/captures", status_code=202, response_model=CaptureAcceptedResponse)
async def upload_capture(
    background_tasks: BackgroundTasks,
    scope_id: UUID = Form(...),
    file: UploadFile = File(...),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
    object_store: ObjectStore = Depends(get_object_store),
) -> CaptureAcceptedResponse:
    """Validate, hash-store, and asynchronously parse an uploaded PCAP/PCAPNG file."""
    data = await file.read()
    service = DefaultForensicsService(db, object_store)
    capture, job, is_duplicate = service.ingest_capture_with_job(
        tenant_id=auth.tenant_id,
        scope_id=scope_id,
        filename=file.filename or "capture.pcap",
        data=data,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        idempotency_key=idempotency_key,
    )
    if not is_duplicate:
        background_tasks.add_task(
            process_capture_job,
            capture_id=capture.id,
            job_id=job.id,
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            correlation_id=auth.request_id,
            session_factory=session_factory,
            object_store=object_store,
        )
    return CaptureAcceptedResponse(
        capture_id=capture.id,
        job_id=job.id,
        sha256=capture.sha256,
        status=capture.status,
        status_url=f"/api/v1/jobs/{job.id}",
    )


@router.get("/captures", response_model=PaginatedResponse[CaptureResponse])
def list_captures(
    status: str | None = Query(default=None, max_length=32),
    scope_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("analyst", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[CaptureResponse]:
    """Tenant-scoped capture metadata (hash, size, status); never packet payloads."""
    query = db.query(Capture).filter_by(tenant_id=auth.tenant_id)
    if status is not None:
        query = query.filter(Capture.status == status)
    if scope_id is not None:
        query = query.filter(Capture.scope_id == scope_id)

    total = query.count()
    offset = _parse_offset_cursor(cursor)
    rows = (
        query.order_by(Capture.created_at.desc(), Capture.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
    items = [
        CaptureResponse(
            id=c.id,
            scope_id=c.scope_id,
            filename=c.filename,
            sha256=c.sha256,
            size_bytes=c.size_bytes,
            status=c.status,
            visibility=c.visibility,
            created_at=c.created_at,
        )
        for c in rows
    ]
    return PaginatedResponse(items=items, next_cursor=next_cursor, total=total)


@router.get("/captures/{capture_id}", response_model=CaptureResponse)
def get_capture(
    capture_id: UUID,
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
) -> CaptureResponse:
    capture = db.query(Capture).filter_by(id=capture_id, tenant_id=auth.tenant_id).first()
    if capture is None:
        raise AppError(
            status_code=404,
            code="CAPTURE_NOT_FOUND",
            message=f"Capture {capture_id} not found",
        )
    return CaptureResponse(
        id=capture.id,
        scope_id=capture.scope_id,
        filename=capture.filename,
        sha256=capture.sha256,
        size_bytes=capture.size_bytes,
        status=capture.status,
        visibility=capture.visibility,
        created_at=capture.created_at,
    )


@router.post("/scans", status_code=202, response_model=JobAcceptedResponse)
def create_scan(
    body: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("analyst")),
    db: Session = Depends(get_db),
    object_store: ObjectStore = Depends(get_object_store),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
) -> JobAcceptedResponse:
    """Authorized active TLS/STARTTLS probe (NET-02): scope + SSRF guarded, audited, async."""
    service = DefaultForensicsService(db, object_store)
    try:
        job_id = service.run_active_probe(
            tenant_id=auth.tenant_id,
            scope_id=body.scope_id,
            asset_ids=body.asset_ids,
            profile=body.profile,
        )
    except AppError as exc:
        db.rollback()
        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action="probe.requested",
                resource=f"scope:{body.scope_id}",
                outcome="denied",
                correlation_id=auth.request_id,
                details={"code": exc.code, "assets": [str(a) for a in body.asset_ids][:20]},
            )
        )
        db.commit()
        raise
    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="probe.requested",
            resource=f"job:{job_id}",
            outcome="success",
            correlation_id=auth.request_id,
            details={"profile": body.profile, "assets": [str(a) for a in body.asset_ids][:20]},
        )
    )
    db.commit()
    background_tasks.add_task(
        run_active_probe_job,
        job_id=job_id,
        tenant_id=auth.tenant_id,
        scope_id=body.scope_id,
        asset_ids=list(body.asset_ids),
        profile=body.profile,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        session_factory=session_factory,
        object_store=object_store,
    )
    return JobAcceptedResponse(
        job_id=job_id,
        status="queued",
        status_url=f"/api/v1/jobs/{job_id}",
    )


@router.get("/jobs/{job_id}", response_model=JobStatusResponse)
def get_job_status(
    job_id: UUID,
    # operator: polls the remediation execution / verification jobs it starts (Sprint 2, GAP-015).
    auth: AuthContext = Depends(require_roles("analyst", "operator")),
    db: Session = Depends(get_db),
) -> JobStatusResponse:
    job = db.query(Job).filter_by(id=job_id, tenant_id=auth.tenant_id).first()
    if job is None:
        raise AppError(
            status_code=404,
            code="JOB_NOT_FOUND",
            message=f"Job {job_id} not found",
        )
    return JobStatusResponse(
        id=job.id,
        kind=job.kind,
        status=job.status,
        progress=job.progress,
        error_code=job.error_code,
        resource_id=job.resource_id,
        updated_at=job.updated_at,
    )


@router.get("/assets", response_model=PaginatedResponse[AssetSummary])
def list_assets(
    kind: str | None = Query(default=None, max_length=64),
    criticality: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AssetSummary]:
    query = db.query(Asset).filter_by(tenant_id=auth.tenant_id)
    if kind is not None:
        query = query.filter(Asset.kind == kind)
    if criticality is not None:
        query = query.filter(Asset.criticality == criticality)

    total = query.count()
    offset = _parse_offset_cursor(cursor)
    rows = (
        query.order_by(Asset.created_at.desc(), Asset.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
    items = [
        AssetSummary(
            id=a.id,
            kind=a.kind,
            hostname=a.hostname,
            criticality=a.criticality,
            confidentiality_years=a.confidentiality_years,
            created_at=a.created_at,
        )
        for a in rows
    ]
    return PaginatedResponse(items=items, next_cursor=next_cursor, total=total)
