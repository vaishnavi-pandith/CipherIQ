"""Reporting & redacted audit log domain service (REP-01, REP-02)."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.interfaces import ObjectStore
from app.core.object_store import LocalObjectStore
from app.models.tables import AuditLog, AuthorizedScope, Job, Report
from app.reporting.redaction import redact_dict

MEDIA_TYPES: dict[str, str] = {
    "json": "application/json; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}


def get_object_store() -> ObjectStore:
    """Return configured content-addressed ObjectStore instance."""
    settings = get_settings()
    return LocalObjectStore(settings.object_store_dir)


def _parse_offset_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        return max(int(cursor), 0)
    except ValueError:
        return 0


def _ensure_authorized_scope(
    db: Session, *, tenant_id: UUID, scope_id: UUID, actor_id: str
) -> AuthorizedScope:
    scope = db.query(AuthorizedScope).filter_by(id=scope_id).first()
    if scope is not None:
        if scope.tenant_id != tenant_id:
            raise AppError(
                status_code=404,
                code="SCOPE_NOT_FOUND",
                message=f"Authorized scope {scope_id} not found",
            )
        return scope

    settings = get_settings()
    if not settings.lab_mode:
        raise AppError(
            status_code=404,
            code="SCOPE_NOT_FOUND",
            message=f"Authorized scope {scope_id} not found",
        )

    scope = AuthorizedScope(
        id=scope_id,
        tenant_id=tenant_id,
        name="lab-default-scope",
        allowed_targets=["127.0.0.1/32", "172.28.0.0/16", "cyber-range"],
        purpose="Lab forensic assessment and reporting scope",
        approver_id=actor_id,
        version=1,
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )
    db.add(scope)
    db.flush()
    return scope


class ReportingService:
    """Manages immutable report generation, integrity-checked downloads, and redacted audit queries."""

    def __init__(self, db: Session, object_store: ObjectStore) -> None:
        self.db = db
        self.object_store = object_store

    def request_report(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        report_format: str,
        snapshot_label: str | None,
        actor_id: str,
        correlation_id: str,
        idempotency_key: str | None = None,
    ) -> tuple[Report, Job, bool]:
        """Validate scope + idempotency key and persist queued Report + Job rows."""
        _ensure_authorized_scope(
            self.db, tenant_id=tenant_id, scope_id=scope_id, actor_id=actor_id
        )

        if idempotency_key:
            existing_job = (
                self.db.query(Job)
                .filter_by(
                    tenant_id=tenant_id,
                    kind="report_generate",
                    idempotency_key=idempotency_key,
                )
                .first()
            )
            if existing_job and existing_job.resource_id:
                existing_report = (
                    self.db.query(Report)
                    .filter_by(id=existing_job.resource_id, tenant_id=tenant_id)
                    .first()
                )
                if existing_report is not None:
                    prev_label = (existing_report.snapshot or {}).get("snapshot_label")
                    if (
                        existing_report.scope_id != scope_id
                        or existing_report.report_format != report_format
                        or prev_label != snapshot_label
                    ):
                        raise AppError(
                            status_code=409,
                            code="IDEMPOTENCY_CONFLICT",
                            message="Idempotency-Key reused with different report parameters",
                        )
                    return existing_report, existing_job, True

        report = Report(
            id=uuid4(),
            tenant_id=tenant_id,
            scope_id=scope_id,
            report_format=report_format,
            snapshot={"snapshot_label": snapshot_label},
            status="queued",
        )
        self.db.add(report)
        self.db.flush()

        job = Job(
            id=uuid4(),
            tenant_id=tenant_id,
            kind="report_generate",
            status="queued",
            progress=0,
            attempts=0,
            idempotency_key=idempotency_key,
            resource_id=report.id,
        )
        self.db.add(job)
        self.db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="report.requested",
                resource=f"report:{report.id}",
                outcome="accepted",
                correlation_id=correlation_id,
                details={
                    "scope_id": str(scope_id),
                    "format": report_format,
                    "snapshot_label": snapshot_label,
                },
            )
        )
        self.db.commit()
        return report, job, False

    def list_reports(
        self,
        *,
        tenant_id: UUID,
        report_format: str | None = None,
        status: str | None = None,
        scope_id: UUID | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[Report], str | None, int]:
        query = self.db.query(Report).filter_by(tenant_id=tenant_id)
        if report_format is not None:
            query = query.filter(Report.report_format == report_format)
        if status is not None:
            query = query.filter(Report.status == status)
        if scope_id is not None:
            query = query.filter(Report.scope_id == scope_id)

        total = query.count()
        offset = _parse_offset_cursor(cursor)
        rows = (
            query.order_by(Report.created_at.desc(), Report.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
        return rows, next_cursor, total

    def get_report(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
        actor_id: str,
        correlation_id: str,
    ) -> Report:
        report = self.db.query(Report).filter_by(id=report_id, tenant_id=tenant_id).first()
        if report is None:
            raise AppError(
                status_code=404,
                code="REPORT_NOT_FOUND",
                message=f"Report {report_id} not found",
            )
        self.db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="report.accessed",
                resource=f"report:{report.id}",
                outcome="allowed",
                correlation_id=correlation_id,
                details={"format": report.report_format, "status": report.status},
            )
        )
        self.db.commit()
        return report

    def download_report(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
        actor_id: str,
        correlation_id: str,
    ) -> tuple[bytes, str, str, str]:
        report = self.db.query(Report).filter_by(id=report_id, tenant_id=tenant_id).first()
        if report is None:
            raise AppError(
                status_code=404,
                code="REPORT_NOT_FOUND",
                message=f"Report {report_id} not found",
            )
        if report.status != "completed" or not report.object_key or not report.object_sha256:
            raise AppError(
                status_code=409,
                code="REPORT_NOT_READY",
                message=f"Report {report_id} is not completed (status={report.status})",
                retryable=report.status in {"queued", "running"},
            )

        if not self.object_store.verify_digest(
            tenant_id=tenant_id,
            object_key=report.object_key,
            expected_sha256=report.object_sha256,
        ):
            self.db.add(
                AuditLog(
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    action="report.downloaded",
                    resource=f"report:{report.id}",
                    outcome="failed",
                    correlation_id=correlation_id,
                    details={"reason": "sha256_mismatch"},
                )
            )
            self.db.commit()
            raise AppError(
                status_code=409,
                code="REPORT_INTEGRITY_FAILED",
                message="Stored report artifact failed SHA-256 integrity verification",
            )

        raw = self.object_store.get_bytes(tenant_id=tenant_id, object_key=report.object_key)
        meta = (report.snapshot or {}).get("_artifact_meta") or {}
        filename = str(meta.get("filename") or f"cipheriq-report-{report.id}.{report.report_format}")
        media_type = MEDIA_TYPES.get(report.report_format, "application/octet-stream")

        self.db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="report.downloaded",
                resource=f"report:{report.id}",
                outcome="allowed",
                correlation_id=correlation_id,
                details={
                    "format": report.report_format,
                    "sha256": report.object_sha256,
                    "size_bytes": len(raw),
                },
            )
        )
        self.db.commit()
        return raw, media_type, filename, report.object_sha256

    def list_audit_logs(
        self,
        *,
        tenant_id: UUID,
        actor_id: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        resource: str | None = None,
        correlation_id: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None, int]:
        query = self.db.query(AuditLog).filter_by(tenant_id=tenant_id)
        if actor_id is not None:
            query = query.filter(AuditLog.actor_id == actor_id)
        if action is not None:
            query = query.filter(AuditLog.action == action)
        if outcome is not None:
            query = query.filter(AuditLog.outcome == outcome)
        if resource is not None:
            query = query.filter(AuditLog.resource.startswith(resource))
        if correlation_id is not None:
            query = query.filter(AuditLog.correlation_id == correlation_id)

        total = query.count()
        offset = _parse_offset_cursor(cursor)
        rows = (
            query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        next_cursor = str(offset + limit) if (offset + len(rows)) < total else None
        entries = [
            {
                "id": row.id,
                "actor_id": row.actor_id,
                "action": row.action,
                "resource": row.resource,
                "outcome": row.outcome,
                "correlation_id": row.correlation_id,
                "details": redact_dict(row.details),
                "created_at": row.created_at,
            }
            for row in rows
        ]
        return entries, next_cursor, total
