"""Forensics ingestion service implementing ForensicsService protocol (Dev 1)."""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.interfaces import ForensicsService, ObjectStore
from app.core.object_store import LocalObjectStore
from app.forensics.active_probe import PROFILES as PROBE_PROFILES
from app.forensics.active_probe import Resolver, authorize_target, default_resolver
from app.forensics.pcap_parser import validate_capture_magic
from app.models import Asset, AuthorizedScope, Capture, Job
from app.outbox import emit_outbox_event

_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def get_object_store() -> ObjectStore:
    settings = get_settings()
    return LocalObjectStore(settings.object_store_dir)


def _ensure_authorized_scope(db: Session, *, tenant_id: UUID, scope_id: UUID, actor_id: str) -> None:
    scope = db.query(AuthorizedScope).filter_by(id=scope_id).first()
    if scope is not None:
        if scope.tenant_id != tenant_id:
            raise AppError(
                status_code=404,
                code="SCOPE_NOT_FOUND",
                message=f"Authorized scope {scope_id} not found",
            )
        return

    settings = get_settings()
    if not settings.lab_mode:
        raise AppError(
            status_code=404,
            code="SCOPE_NOT_FOUND",
            message=f"Authorized scope {scope_id} not found",
        )

    # In LAB_MODE, register the synthetic lab scope automatically on first use
    db.add(
        AuthorizedScope(
            id=scope_id,
            tenant_id=tenant_id,
            name="lab-default-scope",
            allowed_targets=["127.0.0.1/32", "172.28.0.0/16", "cyber-range"],
            purpose="Sprint 1 synthetic cyber-range forensics",
            approver_id=actor_id,
            version=1,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
    )
    db.flush()


class DefaultForensicsService(ForensicsService):
    """Validates, stores, and registers capture ingestion jobs."""

    def __init__(self, db: Session, object_store: ObjectStore) -> None:
        self.db = db
        self.object_store = object_store

    def ingest_capture_with_job(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        filename: str,
        data: bytes,
        actor_id: str,
        correlation_id: str,
        idempotency_key: str | None = None,
    ) -> tuple[Capture, Job, bool]:
        """Validate & store PCAP bytes; returns (capture, job, is_duplicate)."""
        settings = get_settings()
        if len(data) > settings.capture_max_bytes:
            raise AppError(
                status_code=413,
                code="CAPTURE_TOO_LARGE",
                message=f"Capture exceeds max size of {settings.capture_max_bytes} bytes",
            )

        validate_capture_magic(data)
        _ensure_authorized_scope(self.db, tenant_id=tenant_id, scope_id=scope_id, actor_id=actor_id)

        safe_name = _FILENAME_SAFE.sub("_", Path(filename or "capture.pcap").name)[:120]
        sha256_hex = hashlib.sha256(data).hexdigest()

        # Idempotent lookup by Idempotency-Key or (tenant_id, sha256)
        if idempotency_key:
            existing_job = (
                self.db.query(Job)
                .filter_by(tenant_id=tenant_id, kind="capture_parse", idempotency_key=idempotency_key)
                .first()
            )
            if existing_job and existing_job.resource_id:
                existing_cap = (
                    self.db.query(Capture)
                    .filter_by(id=existing_job.resource_id, tenant_id=tenant_id)
                    .first()
                )
                if existing_cap is not None:
                    if existing_cap.sha256 != sha256_hex:
                        raise AppError(
                            status_code=409,
                            code="IDEMPOTENCY_CONFLICT",
                            message="Idempotency-Key reused with different capture payload",
                        )
                    return existing_cap, existing_job, True

        existing_cap = (
            self.db.query(Capture).filter_by(tenant_id=tenant_id, sha256=sha256_hex).first()
        )
        if existing_cap is not None:
            existing_job = (
                self.db.query(Job)
                .filter_by(tenant_id=tenant_id, resource_id=existing_cap.id)
                .order_by(Job.created_at.desc())
                .first()
            )
            if existing_job is not None:
                return existing_cap, existing_job, True

        stored = self.object_store.put_bytes(
            tenant_id=tenant_id,
            namespace="captures",
            filename=safe_name,
            data=data,
        )
        capture = Capture(
            id=uuid4(),
            tenant_id=tenant_id,
            scope_id=scope_id,
            filename=safe_name,
            object_key=stored.object_key,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            status="accepted",
            visibility="tenant",
        )
        job = Job(
            id=uuid4(),
            tenant_id=tenant_id,
            kind="capture_parse",
            status="queued",
            progress=0,
            attempts=0,
            idempotency_key=idempotency_key,
            resource_id=capture.id,
        )
        self.db.add(capture)
        self.db.add(job)
        emit_outbox_event(
            self.db,
            tenant_id=tenant_id,
            event_type="capture.accepted",
            aggregate_id=capture.id,
            revision=1,
            actor_id=actor_id,
            correlation_id=correlation_id,
            payload={
                "capture_id": str(capture.id),
                "filename": capture.filename,
                "sha256": capture.sha256,
                "scope_id": str(scope_id),
            },
        )
        self.db.commit()
        return capture, job, False

    def ingest_capture(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        filename: str,
        data: bytes,
        actor_id: str,
    ) -> UUID:
        capture, _job, _dup = self.ingest_capture_with_job(
            tenant_id=tenant_id,
            scope_id=scope_id,
            filename=filename,
            data=data,
            actor_id=actor_id,
            correlation_id="direct-service",
        )
        return capture.id

    def run_active_probe(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        asset_ids: list[UUID],
        profile: str,
        resolver: Resolver | None = None,
    ) -> UUID:
        """Fail fast (403/404/422) before queueing; the job re-authorises and pins the IP."""
        if profile not in PROBE_PROFILES:
            raise AppError(
                status_code=422,
                code="PROBE_PROFILE_UNKNOWN",
                message=f"Unknown probe profile '{profile}'; allowed: {sorted(PROBE_PROFILES)}",
            )
        _ensure_authorized_scope(self.db, tenant_id=tenant_id, scope_id=scope_id, actor_id="system")
        scope = self.db.query(AuthorizedScope).filter_by(id=scope_id, tenant_id=tenant_id).first()
        assets = (
            self.db.query(Asset)
            .filter(Asset.tenant_id == tenant_id, Asset.id.in_(asset_ids))
            .all()
        )
        if scope is None or len(assets) != len(set(asset_ids)):
            raise AppError(status_code=404, code="ASSET_NOT_FOUND", message="One or more assets not found")
        settings = get_settings()
        for asset in assets:
            port = int((asset.extra_metadata or {}).get("port") or 587)
            authorize_target(
                hostname=asset.hostname,
                port=port,
                scope_targets=scope.allowed_targets,
                scope_expires_at=scope.expires_at,
                global_scope=settings.allowed_scan_scope,
                resolver=resolver or default_resolver,
            )
        job = Job(
            id=uuid4(),
            tenant_id=tenant_id,
            kind=f"active_probe:{profile}",
            status="queued",
            progress=0,
            attempts=0,
            resource_id=asset_ids[0] if asset_ids else None,
        )
        self.db.add(job)
        self.db.commit()
        return job.id
