"""Authorized active probe background job (NET-02, Dev 1)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_session_factory
from app.core.errors import AppError
from app.core.interfaces import ObjectStore
from app.forensics.active_probe import (
    Connector,
    Resolver,
    authorize_target,
    default_connector,
    default_resolver,
    run_probe,
)
from app.forensics.ingest import get_object_store
from app.models import Asset, AuditLog, AuthorizedScope, Finding, Job
from app.outbox import emit_outbox_event
from app.risk_engine.scorer import DefaultRiskService
from app.tls_audit.rules import evaluate_session_rules

DEFAULT_PORT = 587


def target_port(asset: Asset) -> int:
    try:
        return int((asset.extra_metadata or {}).get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        return DEFAULT_PORT


def run_active_probe_job(
    *,
    job_id: UUID,
    tenant_id: UUID,
    scope_id: UUID,
    asset_ids: list[UUID],
    profile: str,
    actor_id: str,
    correlation_id: str,
    session_factory: Callable[[], Session] | None = None,
    object_store: ObjectStore | None = None,
    resolver: Resolver = default_resolver,
    connector: Connector = default_connector,
) -> None:
    factory = session_factory or get_session_factory()
    store = object_store or get_object_store()
    settings = get_settings()
    trust_pem = None
    if settings.probe_trust_bundle:
        try:
            trust_pem = Path(settings.probe_trust_bundle).read_bytes()
        except OSError:
            trust_pem = None

    db = factory()
    try:
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        scope = db.query(AuthorizedScope).filter_by(id=scope_id, tenant_id=tenant_id).first()
        if job is None:
            return
        job.status = "running"
        job.attempts += 1
        job.progress = 5
        db.commit()
        if scope is None:
            job.status = "failed"
            job.error_code = "SCOPE_NOT_FOUND"
            db.commit()
            return

        completed = 0
        refused_codes: list[str] = []
        for index, asset_id in enumerate(asset_ids):
            asset = db.query(Asset).filter_by(id=asset_id, tenant_id=tenant_id).first()
            if asset is None:
                refused_codes.append("ASSET_NOT_FOUND")
                continue
            port = target_port(asset)
            try:
                # Re-authorise inside the job: the IP we connect to is the one checked here.
                target = authorize_target(
                    hostname=asset.hostname,
                    port=port,
                    scope_targets=scope.allowed_targets,
                    scope_expires_at=scope.expires_at,
                    global_scope=settings.allowed_scan_scope,
                    resolver=resolver,
                )
            except AppError as exc:
                refused_codes.append(exc.code)
                db.add(AuditLog(
                    tenant_id=tenant_id, actor_id=actor_id, action="probe.refused",
                    resource=f"asset:{asset.id}", outcome="denied", correlation_id=correlation_id,
                    details={"code": exc.code, "port": port, "job_id": str(job_id)},
                ))
                db.commit()
                continue

            obs = run_probe(target, profile=profile, connector=connector, trust_pem=trust_pem)
            record = {**obs.to_dict(), "asset_id": str(asset.id), "scope_id": str(scope_id),
                      "scope_version": scope.version, "job_id": str(job_id)}
            stored = store.put_bytes(
                tenant_id=tenant_id,
                namespace="probes",
                filename=f"probe-{job_id}-{index}.json",
                data=json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )
            evidence = f"probe:{job_id}:asset:{asset.id}:sha256:{stored.sha256[:12]}"
            probed_at = datetime.now(timezone.utc)

            negotiated = obs.tls_version is not None
            # A refused deprecated-only handshake is the *good* outcome: no findings from it.
            evaluate = obs.status == "completed" and (profile != "deprecated_acceptance" or negotiated)
            created = 0
            if evaluate:
                tls_fields = obs.to_tls_fields()
                proto = target.protocol.upper()
                protocol = f"{proto}+STARTTLS" if target.tls_mode == "starttls" and negotiated else (
                    "TLS" if target.tls_mode == "implicit" else proto
                )
                for item in evaluate_session_rules(
                    stream_id=f"probe:{target.hostname}:{target.port}",
                    protocol=protocol,
                    visibility="partial" if obs.unknown_fields else "verified",
                    tls_fields=tls_fields,
                    evidence_refs=[evidence],
                ):
                    db.add(Finding(
                        id=uuid4(),
                        tenant_id=tenant_id,
                        asset_id=asset.id,
                        session_id=None,
                        rule_id=item.rule_id,
                        rule_version=item.rule_version,
                        category=item.category,
                        severity=item.severity,
                        status=item.status,
                        confidence=item.confidence,
                        visibility=item.visibility,
                        evidence_ids=item.evidence_ids,
                        recommendation_ids=item.recommendation_ids,
                        details={
                            **item.details,
                            "source": "active_probe",
                            "probe_profile": profile,
                            "probe_job_id": str(job_id),
                            "unknown_reason": item.unknown_reason,
                        },
                        observed_at=probed_at,
                    ))
                    created += 1

            summary = {
                "job_id": str(job_id),
                "profile": profile,
                "probed_at": probed_at.isoformat(),
                "status": obs.status,
                "tls_version": obs.tls_version,
                "cipher_suite": obs.cipher_suite,
                "negotiated_group": obs.negotiated_group,
                "starttls_advertised": obs.starttls_advertised,
                "certificate_status": obs.certificate.get("status"),
                "evidence_id": evidence,
                "object_key": stored.object_key,
            }
            asset.extra_metadata = {**dict(asset.extra_metadata or {}), "last_probe": summary}
            emit_outbox_event(
                db,
                tenant_id=tenant_id,
                event_type="probe.completed",
                aggregate_id=asset.id,
                revision=1,
                actor_id=actor_id,
                correlation_id=correlation_id,
                payload={**summary, "asset_id": str(asset.id), "findings_created": created},
            )
            db.add(AuditLog(
                tenant_id=tenant_id, actor_id=actor_id, action="probe.completed",
                resource=f"asset:{asset.id}", outcome="success" if obs.status == "completed" else "failure",
                correlation_id=correlation_id,
                details={"job_id": str(job_id), "pinned_ip": target.pinned_ip, "port": target.port,
                         "profile": profile, "findings_created": created},
            ))
            completed += 1
            job.progress = min(95, 5 + int(90 * (index + 1) / max(len(asset_ids), 1)))
            db.commit()

        if completed:
            DefaultRiskService(db).persist_risk_assessment(
                tenant_id=tenant_id, actor_id=actor_id, correlation_id=correlation_id, scope_id=scope_id
            )
            job.status = "completed"
            job.progress = 100
        else:
            job.status = "failed"
            job.error_code = (refused_codes[0] if refused_codes else "PROBE_FAILED")[:64]
        db.commit()
    except Exception:
        db.rollback()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if job is not None:
            job.status = "failed"
            job.error_code = "PROBE_FAILED"
            db.commit()
    finally:
        db.close()
