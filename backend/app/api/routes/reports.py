"""Forensic reports routes (Dev 3)."""

from collections.abc import Callable
from typing import Any
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, Header, Query, Response
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db, get_session_factory
from app.core.interfaces import ObjectStore
from app.jobs.report_jobs import process_report_job
from app.models.tables import Report
from app.reporting.service import ReportingService, get_object_store
from app.schemas.common import PaginatedResponse
from app.schemas.reporting import (
    EvidenceManifestItem,
    ReportAcceptedResponse,
    ReportCreateRequest,
    ReportResponse,
)

router = APIRouter(tags=["reports"])


def _to_report_response(report: Report) -> ReportResponse:
    snap: dict[str, Any] = report.snapshot if isinstance(report.snapshot, dict) else {}
    meta = snap.get("_artifact_meta") if isinstance(snap.get("_artifact_meta"), dict) else {}
    posture_after = (
        (snap.get("posture") or {}).get("after")
        if isinstance(snap.get("posture"), dict)
        else None
    )
    raw_manifest = snap.get("evidence_manifest") if isinstance(snap.get("evidence_manifest"), list) else []
    manifest_items = [
        EvidenceManifestItem(**item)
        for item in raw_manifest
        if isinstance(item, dict)
    ]

    summary: dict[str, Any] = {}
    if snap and "generated_at" in snap:
        summary = {
            "title": snap.get("title"),
            "generated_at": snap.get("generated_at"),
            "execution_mode": snap.get("execution_mode"),
            "versions": snap.get("versions"),
            "captures_count": len(snap.get("captures") or []),
            "sessions_count": len(snap.get("sessions") or []),
            "findings_count": len(snap.get("findings") or []),
            "residual_risks": snap.get("residual_risks") or [],
            "standards_mappings": snap.get("standards_mappings") or [],
            "limitations": snap.get("limitations") or [],
            "posture_after": posture_after,
        }

    return ReportResponse(
        id=report.id,
        scope_id=report.scope_id,
        format=report.report_format,
        status=report.status,
        object_key=report.object_key,
        object_sha256=report.object_sha256,
        created_at=report.created_at,
        snapshot_label=snap.get("snapshot_label"),
        size_bytes=meta.get("size_bytes"),
        renderer=meta.get("renderer"),
        download_url=(
            f"/api/v1/reports/{report.id}/download"
            if report.status == "completed" and report.object_key
            else None
        ),
        evidence_manifest=manifest_items,
        snapshot_summary=summary,
    )


@router.post("/reports", status_code=202, response_model=ReportAcceptedResponse)
def generate_report(
    body: ReportCreateRequest,
    background_tasks: BackgroundTasks,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("auditor")),
    db: Session = Depends(get_db),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
    object_store: ObjectStore = Depends(get_object_store),
) -> ReportAcceptedResponse:
    service = ReportingService(db, object_store)
    report, job, is_duplicate = service.request_report(
        tenant_id=auth.tenant_id,
        scope_id=body.scope_id,
        report_format=body.format,
        snapshot_label=body.snapshot_label,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        idempotency_key=idempotency_key,
    )
    if not is_duplicate:
        background_tasks.add_task(
            process_report_job,
            report_id=report.id,
            job_id=job.id,
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            correlation_id=auth.request_id,
            snapshot_label=body.snapshot_label,
            session_factory=session_factory,
            object_store=object_store,
        )
    return ReportAcceptedResponse(
        report_id=report.id,
        job_id=job.id,
        status=job.status,
        status_url=f"/api/v1/reports/{report.id}",
    )


@router.get("/reports", response_model=PaginatedResponse[ReportResponse])
def list_reports(
    format: str | None = Query(default=None, pattern="^(json|html|pdf)$"),
    status: str | None = Query(default=None, max_length=32),
    scope_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(require_roles("auditor")),
    db: Session = Depends(get_db),
    object_store: ObjectStore = Depends(get_object_store),
) -> PaginatedResponse[ReportResponse]:
    service = ReportingService(db, object_store)
    rows, next_cursor, total = service.list_reports(
        tenant_id=auth.tenant_id,
        report_format=format,
        status=status,
        scope_id=scope_id,
        limit=limit,
        cursor=cursor,
    )
    return PaginatedResponse(
        items=[_to_report_response(r) for r in rows],
        next_cursor=next_cursor,
        total=total,
    )


@router.get("/reports/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: UUID,
    auth: AuthContext = Depends(require_roles("auditor")),
    db: Session = Depends(get_db),
    object_store: ObjectStore = Depends(get_object_store),
) -> ReportResponse:
    service = ReportingService(db, object_store)
    report = service.get_report(
        tenant_id=auth.tenant_id,
        report_id=report_id,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
    )
    return _to_report_response(report)


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: UUID,
    auth: AuthContext = Depends(require_roles("auditor")),
    db: Session = Depends(get_db),
    object_store: ObjectStore = Depends(get_object_store),
) -> Response:
    service = ReportingService(db, object_store)
    data, media_type, filename, sha256 = service.download_report(
        tenant_id=auth.tenant_id,
        report_id=report_id,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
    )
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "X-CipherIQ-SHA256": sha256,
        },
    )
