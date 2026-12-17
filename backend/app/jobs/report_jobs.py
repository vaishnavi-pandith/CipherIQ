"""Forensic report rendering background tasks (Dev 3)."""

from collections.abc import Callable
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.database import get_session_factory
from app.core.interfaces import ObjectStore
from app.models.tables import AuditLog, Job, Report
from app.outbox import emit_outbox_event
from app.reporting.renderers import render_html, render_json, render_pdf
from app.reporting.service import get_object_store
from app.reporting.snapshot import build_assessment_snapshot


def process_report_job(
    *,
    report_id: UUID,
    job_id: UUID,
    tenant_id: UUID,
    actor_id: str,
    correlation_id: str,
    snapshot_label: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    object_store: ObjectStore | None = None,
) -> None:
    """Build immutable assessment snapshot, render JSON/HTML/PDF, store with SHA-256."""
    factory = session_factory or get_session_factory()
    store = object_store or get_object_store()

    db = factory()
    try:
        report = db.query(Report).filter_by(id=report_id, tenant_id=tenant_id).first()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if report is None or job is None:
            return

        job.status = "running"
        job.attempts += 1
        job.progress = 20
        report.status = "running"
        db.commit()

        snapshot = build_assessment_snapshot(
            db,
            tenant_id=tenant_id,
            scope_id=report.scope_id,
            actor_id=actor_id,
            snapshot_label=snapshot_label,
            correlation_id=correlation_id,
        )
        job.progress = 55
        db.commit()

        fmt = report.report_format
        if fmt == "json":
            artifact_bytes = render_json(snapshot)
            renderer = "json"
        elif fmt == "html":
            artifact_bytes = render_html(snapshot)
            renderer = "html_escaped"
        elif fmt == "pdf":
            html_bytes = render_html(snapshot)
            artifact_bytes, renderer = render_pdf(snapshot, html_bytes)
        else:
            raise ValueError(f"Unsupported report format: {fmt}")

        filename = f"cipheriq-report-{report.id}.{fmt}"
        stored = store.put_bytes(
            tenant_id=tenant_id,
            namespace="reports",
            filename=filename,
            data=artifact_bytes,
        )
        if not store.verify_digest(
            tenant_id=tenant_id,
            object_key=stored.object_key,
            expected_sha256=stored.sha256,
        ):
            raise ValueError("Stored report artifact failed post-write digest check")

        snapshot_record = dict(snapshot)
        snapshot_record["_artifact_meta"] = {
            "size_bytes": stored.size_bytes,
            "renderer": renderer,
            "filename": filename,
        }
        report.snapshot = snapshot_record
        report.object_key = stored.object_key
        report.object_sha256 = stored.sha256
        report.status = "completed"

        emit_outbox_event(
            db,
            tenant_id=tenant_id,
            event_type="report.generated",
            aggregate_id=report.id,
            revision=1,
            actor_id=actor_id,
            correlation_id=correlation_id,
            payload={
                "report_id": str(report.id),
                "scope_id": str(report.scope_id),
                "format": report.report_format,
                "object_key": stored.object_key,
                "object_sha256": stored.sha256,
                "size_bytes": stored.size_bytes,
                "renderer": renderer,
            },
        )
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="report.generated",
                resource=f"report:{report.id}",
                outcome="succeeded",
                correlation_id=correlation_id,
                details={
                    "format": report.report_format,
                    "object_sha256": stored.sha256,
                    "size_bytes": stored.size_bytes,
                    "renderer": renderer,
                },
            )
        )

        job.status = "completed"
        job.progress = 100
        db.commit()
    except Exception:
        db.rollback()
        report = db.query(Report).filter_by(id=report_id, tenant_id=tenant_id).first()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if report is not None:
            report.status = "failed"
        if job is not None:
            job.status = "failed"
            job.error_code = "REPORT_GENERATION_FAILED"
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="report.generated",
                resource=f"report:{report_id}",
                outcome="failed",
                correlation_id=correlation_id,
                details={"error_code": "REPORT_GENERATION_FAILED"},
            )
        )
        db.commit()
    finally:
        db.close()
