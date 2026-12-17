"""Idempotent transactional outbox -> graph projector with revision ordering (GRAPH-03)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.knowledge.ontology import ALLOWED_NODE_LABELS, RULE_TO_SECURITY_LINKS
from app.knowledge.store import GraphStore, tenant_node_key
from app.models.tables import OutboxEvent

SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})

_CANONICAL_ALGORITHMS: dict[str, str] = {
    "x25519": "X25519",
    "secp256r1": "ECDHE-P256",
    "p-256": "ECDHE-P256",
    "ecdhe-p256": "ECDHE-P256",
    "ecdhe-secp256r1": "ECDHE-P256",
    "rsa": "RSA-2048",
    "rsa-2048": "RSA-2048",
    "plaintext": "PLAINTEXT",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
}

_CANONICAL_TLS_PROTOCOLS: dict[str, str] = {
    "tlsv1.3": "TLS_1_3",
    "tls 1.3": "TLS_1_3",
    "tls_1_3": "TLS_1_3",
    "tlsv1.2": "TLS_1_2",
    "tls 1.2": "TLS_1_2",
    "tls_1_2": "TLS_1_2",
    "tlsv1.1": "TLS_1_1",
    "tls 1.1": "TLS_1_1",
    "tls_1_1": "TLS_1_1",
    "tlsv1.0": "TLS_1_0",
    "tls 1.0": "TLS_1_0",
    "tls_1_0": "TLS_1_0",
}


def _canonicalize_algorithm(raw: str) -> str:
    cleaned = raw.strip()
    return _CANONICAL_ALGORITHMS.get(cleaned.lower(), cleaned)


def _canonicalize_tls_protocol(raw: str | None) -> str | None:
    if not raw:
        return None
    return _CANONICAL_TLS_PROTOCOLS.get(raw.strip().lower())

_EVENT_ALIASES: dict[str, str] = {
    "SessionObserved": "session.observed",
    "FindingCreated": "finding.created",
    "FindingUpdated": "finding.updated",
    "RiskAssessed": "risk.assessed",
    "IdentityEnrolled": "identity.enrolled",
    "KeyRotated": "key.rotated",
    "KeyRevoked": "key.revoked",
    "PolicyActivated": "policy.activated",
    "CaptureAccepted": "capture.accepted",
    "CaptureParsed": "capture.parsed",
}

_SENSITIVE_FIELDS: frozenset[str] = frozenset(
    {
        "private_key",
        "secret_key",
        "kem_sk",
        "sig_sk",
        "plaintext",
        "raw_body",
        "mail_body",
        "raw_pcap",
    }
)


@dataclass
class ProjectionStats:
    """Metrics returned after projecting an outbox batch or rebuilding a tenant graph."""

    processed: int = 0
    skipped_stale: int = 0
    quarantined: int = 0
    failed: int = 0
    lag_seconds: float = 0.0


def _sanitize_payload(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k.lower() not in _SENSITIVE_FIELDS}


def _normalize_event_type(raw_type: str) -> str:
    return _EVENT_ALIASES.get(raw_type, raw_type)


class GraphProjector:
    """Projects PostgreSQL OutboxEvent records idempotently into tenant-scoped graph nodes."""

    def __init__(self, store: GraphStore) -> None:
        self._store = store

    def _is_stale(
        self,
        *,
        tenant_id: str,
        label: str,
        entity_id: str,
        incoming_revision: int,
    ) -> bool:
        nk = tenant_node_key(tenant_id, label, entity_id)
        existing = self._store.get_node(label=label, key_field="node_key", key_value=nk)
        if not existing:
            return False
        existing_rev = int(existing.get("properties", {}).get("revision", 0))
        return incoming_revision < existing_rev

    def project_event(self, event: OutboxEvent, *, force: bool = False) -> str:
        """Project a single OutboxEvent; returns 'published', 'skipped_stale', or 'quarantined'."""
        if event.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            return "quarantined"

        event_type = _normalize_event_type(event.event_type)
        tenant_id = str(event.tenant_id)
        agg_id = str(event.aggregate_id)
        payload = _sanitize_payload(dict(event.payload or {}))
        occurred_at = (
            event.occurred_at.isoformat()
            if isinstance(event.occurred_at, datetime)
            else str(event.occurred_at)
        )

        if event_type == "session.observed":
            return self._project_session(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type in {"finding.created", "finding.updated"}:
            return self._project_finding(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type == "risk.assessed":
            return self._project_risk(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type in {"identity.enrolled", "key.rotated", "key.revoked"}:
            return self._project_identity(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type == "policy.activated":
            return self._project_policy(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type in {"capture.accepted", "capture.parsed"}:
            return self._project_capture(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                payload=payload,
                force=force,
            )
        if event_type == "entity.deleted":
            label = str(payload.get("label", ""))
            entity_id = str(payload.get("entity_id", agg_id))
            if label not in ALLOWED_NODE_LABELS:
                return "quarantined"
            self._store.delete_tenant_node(tenant_id=tenant_id, label=label, entity_id=entity_id)
            return "published"
        if event_type.startswith("message."):
            return self._project_message_event(
                tenant_id=tenant_id,
                agg_id=agg_id,
                revision=event.revision,
                occurred_at=occurred_at,
                event_type=event_type,
                payload=payload,
            )

        return "quarantined"

    def _project_session(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        session_id = str(payload.get("session_id") or agg_id)
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="NetworkSession",
            entity_id=session_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        session_nk = tenant_node_key(tenant_id, "NetworkSession", session_id)
        protocol = str(payload.get("protocol") or "SMTP")
        tls_version = payload.get("tls_version")
        visibility = str(payload.get("visibility") or "partial")
        capture_id = str(payload.get("capture_id") or "")

        self._store.upsert_node(
            label="NetworkSession",
            key_field="node_key",
            key_value=session_nk,
            properties={
                "node_key": session_nk,
                "id": session_id,
                "tenant_id": tenant_id,
                "protocol": protocol,
                "tls_version": tls_version,
                "cipher_suite": payload.get("cipher_suite"),
                "visibility": visibility,
                "capture_id": capture_id,
                "src_ip": payload.get("src_ip", ""),
                "dst_ip": payload.get("dst_ip", ""),
                "dst_port": payload.get("dst_port"),
                "observed_at": str(payload.get("observed_at") or occurred_at),
                "revision": revision,
            },
        )

        # Upsert Asset and link HANDLES
        asset_id = str(
            payload.get("asset_id")
            or payload.get("hostname")
            or payload.get("dst_hostname")
            or payload.get("dst_ip")
            or ""
        )
        if asset_id:
            asset_nk = tenant_node_key(tenant_id, "Asset", asset_id)
            hostname = str(
                payload.get("hostname")
                or payload.get("dst_hostname")
                or payload.get("dst_ip")
                or asset_id
            )
            self._store.upsert_node(
                label="Asset",
                key_field="node_key",
                key_value=asset_nk,
                properties={
                    "node_key": asset_nk,
                    "id": asset_id,
                    "tenant_id": tenant_id,
                    "hostname": hostname,
                    "kind": str(payload.get("asset_kind") or "mail-server"),
                },
            )
            self._store.upsert_edge(
                src_label="Asset",
                src_key_field="node_key",
                src_key_value=asset_nk,
                rel_type="HANDLES",
                dst_label="NetworkSession",
                dst_key_field="node_key",
                dst_key_value=session_nk,
                properties={"observed_at": occurred_at},
            )

        # Link application Protocol and canonical TLS Protocol when observed
        if protocol:
            self._store.upsert_node(
                label="Protocol",
                key_field="canonical_id",
                key_value=protocol.upper(),
                properties={"canonical_id": protocol.upper(), "name": protocol.upper()},
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="USES_PROTOCOL",
                dst_label="Protocol",
                dst_key_field="canonical_id",
                dst_key_value=protocol.upper(),
                properties={"tls_version": tls_version},
            )

        canonical_tls = _canonicalize_tls_protocol(
            str(tls_version) if tls_version is not None else None
        )
        if canonical_tls:
            self._store.upsert_node(
                label="Protocol",
                key_field="canonical_id",
                key_value=canonical_tls,
                properties={"canonical_id": canonical_tls, "name": canonical_tls},
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="USES_PROTOCOL",
                dst_label="Protocol",
                dst_key_field="canonical_id",
                dst_key_value=canonical_tls,
                properties={"observed_at": occurred_at},
            )

        # Distinguish negotiated algorithm (NEGOTIATES) vs offered candidates (OFFERS)
        raw_neg = (
            payload.get("negotiated_group")
            or payload.get("negotiated_kex")
            or payload.get("negotiated_algorithm")
        )
        if raw_neg:
            alg_id = _canonicalize_algorithm(str(raw_neg))
        elif tls_version is None:
            alg_id = "PLAINTEXT"
        else:
            alg_id = ""

        if alg_id:
            self._store.upsert_node(
                label="CryptoAlgorithm",
                key_field="canonical_id",
                key_value=alg_id,
                properties={"canonical_id": alg_id, "name": alg_id},
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="NEGOTIATES",
                dst_label="CryptoAlgorithm",
                dst_key_field="canonical_id",
                dst_key_value=alg_id,
                properties={"observed_at": occurred_at},
            )

        for offered in payload.get("offered_algorithms", []):
            off_id = _canonicalize_algorithm(str(offered))
            self._store.upsert_node(
                label="CryptoAlgorithm",
                key_field="canonical_id",
                key_value=off_id,
                properties={"canonical_id": off_id, "name": off_id},
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="OFFERS",
                dst_label="CryptoAlgorithm",
                dst_key_field="canonical_id",
                dst_key_value=off_id,
                properties={"observed_at": occurred_at},
            )

        # Optional Certificate fingerprint
        cert_fp = payload.get("certificate_fingerprint")
        if cert_fp:
            cert_nk = tenant_node_key(tenant_id, "Certificate", str(cert_fp))
            self._store.upsert_node(
                label="Certificate",
                key_field="node_key",
                key_value=cert_nk,
                properties={
                    "node_key": cert_nk,
                    "id": str(cert_fp),
                    "tenant_id": tenant_id,
                    "fingerprint": str(cert_fp),
                    "valid": payload.get("certificate_valid"),
                },
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="HAS_CERTIFICATE",
                dst_label="Certificate",
                dst_key_field="node_key",
                dst_key_value=cert_nk,
                properties={"observed_at": occurred_at},
            )

        # Link capture evidence
        if capture_id:
            ev_nk = tenant_node_key(tenant_id, "Evidence", capture_id)
            self._store.upsert_node(
                label="Evidence",
                key_field="node_key",
                key_value=ev_nk,
                properties={
                    "node_key": ev_nk,
                    "id": capture_id,
                    "tenant_id": tenant_id,
                    "kind": "capture",
                    "sha256": str(payload.get("capture_sha256") or ""),
                },
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=session_nk,
                rel_type="SUPPORTED_BY",
                dst_label="Evidence",
                dst_key_field="node_key",
                dst_key_value=ev_nk,
                properties={"stream_id": str(payload.get("stream_id") or "")},
            )

        return "published"

    def _project_finding(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        finding_id = str(payload.get("finding_id") or agg_id)
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="Finding",
            entity_id=finding_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        finding_nk = tenant_node_key(tenant_id, "Finding", finding_id)
        rule_id = str(payload.get("rule_id") or "")
        self._store.upsert_node(
            label="Finding",
            key_field="node_key",
            key_value=finding_nk,
            properties={
                "node_key": finding_nk,
                "id": finding_id,
                "tenant_id": tenant_id,
                "rule_id": rule_id,
                "rule_version": str(payload.get("rule_version") or "v1"),
                "category": str(payload.get("category") or "crypto"),
                "severity": str(payload.get("severity") or "medium"),
                "status": str(payload.get("status") or "open"),
                "confidence": float(payload.get("confidence", 1.0)),
                "visibility": str(payload.get("visibility") or "verified"),
                "observed_at": str(payload.get("observed_at") or occurred_at),
                "revision": revision,
            },
        )

        if payload.get("asset_id"):
            asset_nk = tenant_node_key(tenant_id, "Asset", str(payload["asset_id"]))
            self._store.upsert_node(
                label="Asset",
                key_field="node_key",
                key_value=asset_nk,
                properties={
                    "node_key": asset_nk,
                    "id": str(payload["asset_id"]),
                    "tenant_id": tenant_id,
                },
            )
            self._store.upsert_edge(
                src_label="Asset",
                src_key_field="node_key",
                src_key_value=asset_nk,
                rel_type="HAS_FINDING",
                dst_label="Finding",
                dst_key_field="node_key",
                dst_key_value=finding_nk,
                properties={"observed_at": occurred_at},
            )

        if payload.get("session_id"):
            sess_nk = tenant_node_key(tenant_id, "NetworkSession", str(payload["session_id"]))
            self._store.upsert_node(
                label="NetworkSession",
                key_field="node_key",
                key_value=sess_nk,
                properties={
                    "node_key": sess_nk,
                    "id": str(payload["session_id"]),
                    "tenant_id": tenant_id,
                },
            )
            self._store.upsert_edge(
                src_label="NetworkSession",
                src_key_field="node_key",
                src_key_value=sess_nk,
                rel_type="HAS_FINDING",
                dst_label="Finding",
                dst_key_field="node_key",
                dst_key_value=finding_nk,
                properties={"observed_at": occurred_at},
            )

        for ev_id in payload.get("evidence_ids", []):
            ev_nk = tenant_node_key(tenant_id, "Evidence", str(ev_id))
            self._store.upsert_node(
                label="Evidence",
                key_field="node_key",
                key_value=ev_nk,
                properties={
                    "node_key": ev_nk,
                    "id": str(ev_id),
                    "tenant_id": tenant_id,
                },
            )
            self._store.upsert_edge(
                src_label="Finding",
                src_key_field="node_key",
                src_key_value=finding_nk,
                rel_type="SUPPORTED_BY",
                dst_label="Evidence",
                dst_key_field="node_key",
                dst_key_value=ev_nk,
            )

        # Connect deterministic forensic rules to curated security standards/threats/remediations
        links = RULE_TO_SECURITY_LINKS.get(rule_id, {})
        for threat_id in links.get("threats", []):
            lbl = "Threat" if threat_id.startswith("HNDL") else "Vulnerability"
            self._store.upsert_edge(
                src_label="Finding",
                src_key_field="node_key",
                src_key_value=finding_nk,
                rel_type="VULNERABLE_TO",
                dst_label=lbl,
                dst_key_field="canonical_id",
                dst_key_value=threat_id,
                properties={"rule_id": rule_id},
            )
        for std_id in links.get("standards", []):
            self._store.upsert_edge(
                src_label="Finding",
                src_key_field="node_key",
                src_key_value=finding_nk,
                rel_type="STANDARDIZED_BY",
                dst_label="Standard",
                dst_key_field="canonical_id",
                dst_key_value=std_id,
                properties={"rule_id": rule_id},
            )
        for rem_id in links.get("remediations", []):
            self._store.upsert_edge(
                src_label="Finding",
                src_key_field="node_key",
                src_key_value=finding_nk,
                rel_type="MITIGATED_BY",
                dst_label="Remediation",
                dst_key_field="canonical_id",
                dst_key_value=rem_id,
                properties={"rule_id": rule_id},
            )

        return "published"

    def _project_risk(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        assessment_id = str(payload.get("assessment_id") or agg_id)
        asset_id = str(payload.get("asset_id") or f"tenant-posture-{assessment_id}")
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="Asset",
            entity_id=asset_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        asset_nk = tenant_node_key(tenant_id, "Asset", asset_id)
        self._store.upsert_node(
            label="Asset",
            key_field="node_key",
            key_value=asset_nk,
            properties={
                "node_key": asset_nk,
                "id": asset_id,
                "tenant_id": tenant_id,
                "overall_status": str(payload.get("overall_status") or "unknown"),
                "dimension_scores_json": json.dumps(
                    payload.get("dimension_scores", {}), sort_keys=True
                ),
                "coverage_ratio": float(payload.get("coverage_ratio", 0.0)),
                "critical_overrides": [str(x) for x in payload.get("critical_overrides", [])],
                "weights_version": str(payload.get("weights_version") or "v1"),
                "last_assessed_at": occurred_at,
                "revision": revision,
            },
        )
        return "published"

    def _project_identity(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        identity_id = str(payload.get("identity_id") or agg_id)
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="Identity",
            entity_id=identity_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        ident_nk = tenant_node_key(tenant_id, "Identity", identity_id)
        self._store.upsert_node(
            label="Identity",
            key_field="node_key",
            key_value=ident_nk,
            properties={
                "node_key": ident_nk,
                "id": identity_id,
                "tenant_id": tenant_id,
                "email": str(payload.get("email") or ""),
                "profile": str(payload.get("profile") or "HYBRID_PQC_V1"),
                "fingerprint": str(payload.get("fingerprint") or ""),
                "key_epoch": int(payload.get("key_epoch") or 1),
                "status": str(payload.get("status") or "active"),
                "updated_at": occurred_at,
                "revision": revision,
            },
        )
        return "published"

    def _project_policy(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        policy_id = str(payload.get("policy_id") or agg_id)
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="SecurityPolicy",
            entity_id=policy_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        pol_nk = tenant_node_key(tenant_id, "SecurityPolicy", policy_id)
        self._store.upsert_node(
            label="SecurityPolicy",
            key_field="node_key",
            key_value=pol_nk,
            properties={
                "node_key": pol_nk,
                "id": policy_id,
                "tenant_id": tenant_id,
                "name": str(payload.get("name") or ""),
                "subject": str(payload.get("subject") or ""),
                "version": int(payload.get("version") or 1),
                "status": str(payload.get("status") or "active"),
                "effect": str(payload.get("effect") or "allow"),
                "activated_at": occurred_at,
                "revision": revision,
            },
        )
        return "published"

    def _project_capture(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        payload: dict[str, Any],
        force: bool,
    ) -> str:
        capture_id = str(payload.get("capture_id") or agg_id)
        if not force and self._is_stale(
            tenant_id=tenant_id,
            label="Evidence",
            entity_id=capture_id,
            incoming_revision=revision,
        ):
            return "skipped_stale"

        ev_nk = tenant_node_key(tenant_id, "Evidence", capture_id)
        self._store.upsert_node(
            label="Evidence",
            key_field="node_key",
            key_value=ev_nk,
            properties={
                "node_key": ev_nk,
                "id": capture_id,
                "tenant_id": tenant_id,
                "kind": "capture",
                "filename": str(payload.get("filename") or ""),
                "sha256": str(payload.get("sha256") or ""),
                "status": str(payload.get("status") or "accepted"),
                "observed_at": occurred_at,
                "revision": revision,
            },
        )
        return "published"

    def _project_message_event(
        self,
        *,
        tenant_id: str,
        agg_id: str,
        revision: int,
        occurred_at: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> str:
        ev_nk = tenant_node_key(tenant_id, "Evidence", f"msg-{agg_id}")
        self._store.upsert_node(
            label="Evidence",
            key_field="node_key",
            key_value=ev_nk,
            properties={
                "node_key": ev_nk,
                "id": f"msg-{agg_id}",
                "tenant_id": tenant_id,
                "kind": "endpoint_telemetry",
                "event_type": event_type,
                "profile": str(payload.get("profile") or ""),
                "outcome": str(payload.get("outcome") or ""),
                "observed_at": occurred_at,
                "revision": revision,
            },
        )
        return "published"

    def rebuild_tenant_graph(
        self,
        db: Session,
        *,
        tenant_id: UUID,
    ) -> ProjectionStats:
        """Delete only this tenant's projected nodes and replay all outbox events in order."""
        self._store.delete_tenant_subgraph(tenant_id=str(tenant_id))
        events = (
            db.query(OutboxEvent)
            .filter(OutboxEvent.tenant_id == tenant_id)
            .order_by(OutboxEvent.created_at.asc(), OutboxEvent.id.asc())
            .all()
        )
        stats = ProjectionStats()
        for ev in events:
            outcome = self.project_event(ev, force=True)
            if outcome == "published":
                ev.publish_state = "published"
                stats.processed += 1
            elif outcome == "skipped_stale":
                ev.publish_state = "skipped_stale"
                stats.skipped_stale += 1
            else:
                ev.publish_state = "quarantined"
                stats.quarantined += 1
        db.commit()
        return stats


def compute_outbox_lag_seconds(events: list[OutboxEvent]) -> float:
    """Compute age in seconds of the oldest pending event in the batch."""
    if not events:
        return 0.0
    now = datetime.now(timezone.utc)
    ages = []
    for ev in events:
        occ = ev.occurred_at
        if occ.tzinfo is None:
            occ = occ.replace(tzinfo=timezone.utc)
        ages.append(max(0.0, (now - occ).total_seconds()))
    return max(ages, default=0.0)
