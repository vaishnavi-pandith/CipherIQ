"""Forensics background job tasks (Dev 1)."""

from collections.abc import Callable
import hashlib
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.core.database import get_session_factory
from app.core.interfaces import ObjectStore
from app.forensics.ingest import get_object_store
from app.forensics.pcap_parser import parse_pcap_bytes
from app.models import Asset, Capture, Finding, Job, NetworkSession
from app.outbox import emit_outbox_event
from app.risk_engine.scorer import DefaultRiskService
from app.tls_audit.rules import evaluate_session_rules


def process_capture_job(
    *,
    capture_id: UUID,
    job_id: UUID,
    tenant_id: UUID,
    actor_id: str,
    correlation_id: str,
    session_factory: Callable[[], Session] | None = None,
    object_store: ObjectStore | None = None,
) -> None:
    """Parse stored capture bytes, evaluate 9 TLS/mail rules, and assess quantum risk."""
    factory = session_factory or get_session_factory()
    store = object_store or get_object_store()

    db = factory()
    try:
        capture = db.query(Capture).filter_by(id=capture_id, tenant_id=tenant_id).first()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if capture is None or job is None:
            return

        job.status = "running"
        job.attempts += 1
        job.progress = 15
        db.commit()

        raw_bytes = store.get_bytes(tenant_id=tenant_id, object_key=capture.object_key)
        if hashlib.sha256(raw_bytes).hexdigest() != capture.sha256:
            raise ValueError("Capture SHA-256 verification failed")

        parsed_sessions = parse_pcap_bytes(raw_bytes)
        job.progress = 55
        db.commit()

        session_count = 0
        finding_count = 0

        for p_sess in parsed_sessions:
            hostname = str(p_sess.tls_fields.get("sni") or p_sess.dst_ip)
            asset = (
                db.query(Asset)
                .filter_by(tenant_id=tenant_id, hostname=hostname, kind="mail_server")
                .first()
            )
            if asset is None:
                asset = Asset(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    kind="mail_server",
                    hostname=hostname,
                    criticality="high",
                    confidentiality_years=10,
                    extra_metadata={"ip": p_sess.dst_ip, "port": p_sess.dst_port},
                )
                db.add(asset)
                db.flush()

            existing_sess = (
                db.query(NetworkSession)
                .filter_by(capture_id=capture.id, stream_id=p_sess.stream_id)
                .first()
            )
            if existing_sess is not None:
                continue

            session_row = NetworkSession(
                id=uuid4(),
                tenant_id=tenant_id,
                capture_id=capture.id,
                asset_id=asset.id,
                stream_id=p_sess.stream_id,
                src_ip=p_sess.src_ip,
                dst_ip=p_sess.dst_ip,
                dst_port=p_sess.dst_port,
                protocol=p_sess.protocol,
                tls_fields={
                    **p_sess.tls_fields,
                    "packet_numbers": p_sess.packet_numbers,
                },
                visibility=p_sess.visibility,
                observed_at=p_sess.observed_at,
            )
            db.add(session_row)
            db.flush()
            session_count += 1

            evidence_refs = [
                f"capture:{capture.id}:sha256:{capture.sha256[:12]}",
                f"session:{session_row.id}:stream:{p_sess.stream_id}",
            ]

            emit_outbox_event(
                db,
                tenant_id=tenant_id,
                event_type="session.observed",
                aggregate_id=session_row.id,
                revision=1,
                actor_id=actor_id,
                correlation_id=correlation_id,
                payload={
                    "session_id": str(session_row.id),
                    "capture_id": str(capture.id),
                    "asset_id": str(asset.id),
                    "hostname": asset.hostname,
                    "protocol": session_row.protocol,
                    "tls_version": session_row.tls_fields.get("tls_version"),
                    "cipher_suite": session_row.tls_fields.get("cipher_suite"),
                    "negotiated_group": session_row.tls_fields.get("negotiated_group"),
                    "visibility": session_row.visibility,
                },
            )

            evaluated = evaluate_session_rules(
                stream_id=p_sess.stream_id,
                protocol=p_sess.protocol,
                visibility=p_sess.visibility,
                tls_fields=p_sess.tls_fields,
                evidence_refs=evidence_refs,
            )
            for item in evaluated:
                finding_row = Finding(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    asset_id=asset.id,
                    session_id=session_row.id,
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
                        "unknown_reason": item.unknown_reason,
                    },
                    observed_at=p_sess.observed_at,
                )
                db.add(finding_row)
                db.flush()
                finding_count += 1

                emit_outbox_event(
                    db,
                    tenant_id=tenant_id,
                    event_type="finding.created",
                    aggregate_id=finding_row.id,
                    revision=1,
                    actor_id=actor_id,
                    correlation_id=correlation_id,
                    payload={
                        "finding_id": str(finding_row.id),
                        "asset_id": str(asset.id),
                        "session_id": str(session_row.id),
                        "rule_id": finding_row.rule_id,
                        "severity": finding_row.severity,
                        "status": finding_row.status,
                    },
                )

        capture.status = "parsed"
        capture.visibility = (
            "partial"
            if any(s.visibility in {"partial", "unknown"} for s in parsed_sessions)
            else "verified"
        )
        emit_outbox_event(
            db,
            tenant_id=tenant_id,
            event_type="capture.parsed",
            aggregate_id=capture.id,
            revision=2,
            actor_id=actor_id,
            correlation_id=correlation_id,
            payload={
                "capture_id": str(capture.id),
                "sessions_parsed": session_count,
                "findings_created": finding_count,
            },
        )

        db.flush()
        DefaultRiskService(db).persist_risk_assessment(
            tenant_id=tenant_id,
            actor_id=actor_id,
            correlation_id=correlation_id,
            scope_id=capture.scope_id,
        )

        job.status = "completed"
        job.progress = 100
        db.commit()
    except Exception:
        db.rollback()
        capture = db.query(Capture).filter_by(id=capture_id, tenant_id=tenant_id).first()
        job = db.query(Job).filter_by(id=job_id, tenant_id=tenant_id).first()
        if capture is not None:
            capture.status = "failed"
        if job is not None:
            job.status = "failed"
            job.error_code = "PARSE_FAILED"
        db.commit()
    finally:
        db.close()
