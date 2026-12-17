"""Deterministic 5-dimension quantum posture and HNDL readiness scorer (M03)."""

from collections import Counter
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.core.interfaces import RiskService
from app.models import (
    Asset,
    Finding,
    Identity,
    NetworkSession,
    RiskAssessment,
    SecurityPolicy,
)
from app.outbox import emit_outbox_event
from app.schemas.risk import (
    DimensionScore,
    MigrationPhase,
    QuantumReadinessResponse,
    RiskPostureResponse,
)

WEIGHTS_VERSION = "risk-weights-v1.0.0"

DIMENSION_WEIGHTS: dict[str, float] = {
    "transport_security": 0.25,
    "message_quantum_resistance": 0.35,
    "identity_assurance": 0.15,
    "message_integrity": 0.15,
    "key_management": 0.10,
}

CRITICAL_OVERRIDE_RULES = (
    "MAIL_PLAINTEXT",
    "TLS_DEPRECATED",
    "TLS_WEAK_CIPHER",
    "CERT_INVALID",
    "KEX_NO_FS",
)


def _score_dimension(
    *,
    name: str,
    checks: list[tuple[str, float, bool | None]],
    unknown_fields: list[str],
) -> DimensionScore:
    """Compute passed_weight/observed_weight*100 and coverage_ratio without fake green."""
    total_weight = sum(w for _label, w, _res in checks)
    observed = [(w, res) for _label, w, res in checks if res is not None]
    observed_weight = sum(w for w, _res in observed)

    if total_weight <= 0 or observed_weight <= 0:
        return DimensionScore(
            dimension=name,
            score=None,
            status="unknown",
            coverage_ratio=0.0,
            unknown_fields=unknown_fields,
        )

    passed_weight = sum(w for w, res in observed if res is True)
    score = round((passed_weight / observed_weight) * 100.0, 1)
    coverage = round(observed_weight / total_weight, 3)

    if score >= 80.0 and coverage >= 1.0:
        status = "verified"
    elif score < 50.0:
        status = "failed"
    else:
        status = "partial"

    return DimensionScore(
        dimension=name,
        score=score,
        status=status,
        coverage_ratio=coverage,
        unknown_fields=unknown_fields,
    )


class DefaultRiskService(RiskService):
    """Evaluates 5 independent risk dimensions and HNDL exposure from PostgreSQL state."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def evaluate_posture(self, *, tenant_id: UUID) -> RiskPostureResponse:
        sessions = self.db.query(NetworkSession).filter_by(tenant_id=tenant_id).all()
        findings = (
            self.db.query(Finding)
            .filter_by(tenant_id=tenant_id, status="open")
            .all()
        )
        identities = self.db.query(Identity).filter_by(tenant_id=tenant_id).all()
        policies = (
            self.db.query(SecurityPolicy)
            .filter_by(tenant_id=tenant_id, status="active")
            .all()
        )

        now = datetime.now(timezone.utc)
        if not sessions and not identities and not policies:
            empty_dims = [
                DimensionScore(
                    dimension=dim,
                    score=None,
                    status="unknown",
                    coverage_ratio=0.0,
                    unknown_fields=["no_observations_yet"],
                )
                for dim in DIMENSION_WEIGHTS
            ]
            return RiskPostureResponse(
                assessment_id=None,
                assessed_at=now,
                overall_status="unknown",
                coverage_ratio=0.0,
                dimensions=empty_dims,
                critical_overrides=[],
            )

        open_counts = Counter(f.rule_id for f in findings)
        has_sessions = len(sessions) > 0
        tls_sessions = [s for s in sessions if s.tls_fields.get("tls_observed")]

        # 1. Transport Security (passes TLS 1.3 even when KEX is classical)
        transport_checks: list[tuple[str, float, bool | None]] = [
            ("no_plaintext_mail", 40.0, (open_counts["MAIL_PLAINTEXT"] == 0) if has_sessions else None),
            ("no_deprecated_tls", 30.0, (open_counts["TLS_DEPRECATED"] == 0) if has_sessions else None),
            ("no_weak_cipher", 15.0, (open_counts["TLS_WEAK_CIPHER"] == 0) if has_sessions else None),
            ("starttls_enforced", 15.0, (open_counts["UPGRADE_MISSING"] == 0) if has_sessions else None),
        ]
        transport_unknown: list[str] = []
        if not has_sessions:
            transport_unknown.append("network_sessions")
        dim_transport = _score_dimension(
            name="transport_security",
            checks=transport_checks,
            unknown_fields=transport_unknown,
        )

        # 2. Message Quantum Resistance
        pqc_policy_active = any(
            p.conditions.get("required_profile") == "HYBRID_PQC_V1" for p in policies
        )
        has_hybrid_kex = any(
            f.rule_id == "HYBRID_KEX_OBSERVED"
            for f in self.db.query(Finding).filter_by(tenant_id=tenant_id).all()
        )
        has_classical_kex = open_counts["KEX_CLASSICAL"] > 0 or open_counts["KEX_NO_FS"] > 0
        kex_observed = has_hybrid_kex or has_classical_kex

        quantum_checks: list[tuple[str, float, bool | None]] = [
            (
                "hybrid_pqc_envelope_policy",
                60.0,
                True if pqc_policy_active else (False if has_sessions else None),
            ),
            (
                "hybrid_transport_kex",
                40.0,
                True if has_hybrid_kex else (False if kex_observed else None),
            ),
        ]
        quantum_unknown: list[str] = []
        if not pqc_policy_active:
            quantum_unknown.append("endpoint_hybrid_pqc_envelope")
        if not kex_observed:
            quantum_unknown.append("negotiated_kex_group")
        dim_quantum = _score_dimension(
            name="message_quantum_resistance",
            checks=quantum_checks,
            unknown_fields=quantum_unknown,
        )

        # 3. Identity Assurance (passive TLS 1.3 leaves cert_status='unknown' -> score=None!)
        cert_statuses = [
            s.tls_fields.get("cert_status")
            for s in tls_sessions
            if s.tls_fields.get("cert_status") in {"verified", "invalid"}
        ]
        cert_observed = len(cert_statuses) > 0 or open_counts["CERT_INVALID"] > 0
        cert_passed = (
            (open_counts["CERT_INVALID"] == 0 and "invalid" not in cert_statuses)
            if cert_observed
            else None
        )
        identity_enrolled = len(identities) > 0
        identity_checks: list[tuple[str, float, bool | None]] = [
            ("server_certificate_trust", 50.0, cert_passed),
            (
                "endpoint_pqc_identity_enrolled",
                50.0,
                any(i.status == "active" for i in identities) if identity_enrolled else None,
            ),
        ]
        identity_unknown: list[str] = []
        if not cert_observed:
            identity_unknown.append("server_certificate")
        if not identity_enrolled:
            identity_unknown.append("endpoint_pqc_identities")
        dim_identity = _score_dimension(
            name="identity_assurance",
            checks=identity_checks,
            unknown_fields=identity_unknown,
        )

        # 4. Message Integrity
        transport_integrity: bool | None = None
        if has_sessions:
            transport_integrity = (
                open_counts["MAIL_PLAINTEXT"] == 0 and open_counts["TLS_WEAK_CIPHER"] == 0
            )
        integrity_checks: list[tuple[str, float, bool | None]] = [
            ("transport_aead_integrity", 50.0, transport_integrity),
            (
                "mldsa65_envelope_signatures",
                50.0,
                True if pqc_policy_active and identity_enrolled else None,
            ),
        ]
        integrity_unknown = [] if (pqc_policy_active and identity_enrolled) else ["mldsa65_signatures"]
        dim_integrity = _score_dimension(
            name="message_integrity",
            checks=integrity_checks,
            unknown_fields=integrity_unknown,
        )

        # 5. Key Management
        fs_observed = len(tls_sessions) > 0 or open_counts["KEX_NO_FS"] > 0
        km_checks: list[tuple[str, float, bool | None]] = [
            ("ephemeral_forward_secrecy", 50.0, (open_counts["KEX_NO_FS"] == 0) if fs_observed else None),
            (
                "key_directory_hygiene",
                50.0,
                all(i.status != "compromised" for i in identities) if identity_enrolled else None,
            ),
        ]
        km_unknown: list[str] = []
        if not fs_observed:
            km_unknown.append("forward_secrecy")
        if not identity_enrolled:
            km_unknown.append("endpoint_key_epochs")
        dim_km = _score_dimension(
            name="key_management",
            checks=km_checks,
            unknown_fields=km_unknown,
        )

        dimensions = [dim_transport, dim_quantum, dim_identity, dim_integrity, dim_km]
        overall_coverage = round(
            sum(DIMENSION_WEIGHTS[d.dimension] * d.coverage_ratio for d in dimensions),
            3,
        )

        critical_overrides = [
            f"{rule}: {open_counts[rule]} open finding(s)"
            for rule in CRITICAL_OVERRIDE_RULES
            if open_counts[rule] > 0
        ]

        if critical_overrides:
            overall_status = "failed"
        elif any(d.status == "unknown" for d in dimensions) or overall_coverage < 1.0:
            overall_status = "partial"
        else:
            overall_status = "verified"

        latest_assessment = (
            self.db.query(RiskAssessment)
            .filter_by(tenant_id=tenant_id)
            .order_by(RiskAssessment.created_at.desc())
            .first()
        )

        return RiskPostureResponse(
            assessment_id=latest_assessment.id if latest_assessment else None,
            assessed_at=latest_assessment.created_at if latest_assessment else now,
            overall_status=overall_status,
            coverage_ratio=overall_coverage,
            dimensions=dimensions,
            critical_overrides=critical_overrides,
        )

    def assess_posture(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID | None = None,
    ) -> dict[str, Any]:
        _ = scope_id
        return self.evaluate_posture(tenant_id=tenant_id).model_dump(mode="json")

    def persist_risk_assessment(
        self,
        *,
        tenant_id: UUID,
        actor_id: str,
        correlation_id: str,
        scope_id: UUID | None = None,
    ) -> RiskAssessment:
        """Compute and persist an immutable RiskAssessment snapshot + risk.assessed event."""
        posture = self.evaluate_posture(tenant_id=tenant_id)
        open_finding_ids = [
            str(f.id)
            for f in self.db.query(Finding).filter_by(tenant_id=tenant_id, status="open").all()
        ]
        record = RiskAssessment(
            id=uuid4(),
            tenant_id=tenant_id,
            scope_id=scope_id,
            asset_id=None,
            dimension_scores={
                d.dimension: {
                    "score": d.score,
                    "status": d.status,
                    "coverage_ratio": d.coverage_ratio,
                    "unknown_fields": d.unknown_fields,
                }
                for d in posture.dimensions
            },
            coverage_ratio=posture.coverage_ratio,
            weights_version=WEIGHTS_VERSION,
            critical_overrides=posture.critical_overrides,
            findings_refs=open_finding_ids,
        )
        self.db.add(record)
        emit_outbox_event(
            self.db,
            tenant_id=tenant_id,
            event_type="risk.assessed",
            aggregate_id=record.id,
            revision=1,
            actor_id=actor_id,
            correlation_id=correlation_id,
            payload={
                "assessment_id": str(record.id),
                "overall_status": posture.overall_status,
                "coverage_ratio": posture.coverage_ratio,
                "critical_overrides": posture.critical_overrides,
            },
        )
        return record

    def compute_quantum_readiness(self, *, tenant_id: UUID) -> QuantumReadinessResponse:
        """Derive HNDL exposure, observed classical dependencies, and migration roadmap."""
        sessions = self.db.query(NetworkSession).filter_by(tenant_id=tenant_id).all()
        findings = (
            self.db.query(Finding)
            .filter_by(tenant_id=tenant_id, status="open")
            .all()
        )
        assets = self.db.query(Asset).filter_by(tenant_id=tenant_id).all()
        policies = (
            self.db.query(SecurityPolicy)
            .filter_by(tenant_id=tenant_id, status="active")
            .all()
        )

        now = datetime.now(timezone.utc)
        if not sessions and not findings:
            return QuantumReadinessResponse(
                assessed_at=now,
                hndl_exposure_status="unknown",
                confidentiality_horizon_years=None,
                dependencies=[],
                roadmap=[],
            )

        open_rules = {f.rule_id for f in findings}
        pqc_enforced = any(
            p.conditions.get("required_profile") == "HYBRID_PQC_V1" for p in policies
        )

        dependencies: list[str] = []
        for s in sessions:
            grp = s.tls_fields.get("negotiated_group")
            cs = s.tls_fields.get("cipher_suite")
            ver = s.tls_fields.get("tls_version")
            if grp and grp not in dependencies:
                dependencies.append(str(grp))
            if cs and cs not in dependencies:
                dependencies.append(str(cs))
            if ver and ver not in dependencies:
                dependencies.append(str(ver))

        horizon_years = max((a.confidentiality_years for a in assets), default=10)

        if "MAIL_PLAINTEXT" in open_rules or "TLS_DEPRECATED" in open_rules or "KEX_NO_FS" in open_rules:
            hndl_status = "critical"
        elif "KEX_CLASSICAL" in open_rules and not pqc_enforced:
            hndl_status = "high"
        elif pqc_enforced and "KEX_CLASSICAL" in open_rules:
            hndl_status = "mitigated_app_layer_transport_classical"
        else:
            hndl_status = "low"

        roadmap = [
            MigrationPhase(
                phase="Phase 1 (Immediate)",
                title="Eliminate plaintext SMTP, deprecated TLS, and untrusted certificates",
                priority="critical"
                if open_rules & {"MAIL_PLAINTEXT", "TLS_DEPRECATED", "CERT_INVALID", "UPGRADE_MISSING"}
                else "medium",
                target_controls=["TLSv1.2+", "STARTTLS_REQUIRED", "VALID_X509_CA"],
            ),
            MigrationPhase(
                phase="Phase 2 (Short-term)",
                title="Deploy HYBRID_PQC_V1 endpoint message protection (ML-KEM-768 + X25519 + ML-DSA-65)",
                priority="high" if not pqc_enforced else "completed",
                target_controls=["HYBRID_PQC_V1", "FIPS_203_ML_KEM_768", "FIPS_204_ML_DSA_65"],
            ),
            MigrationPhase(
                phase="Phase 3 (Medium-term)",
                title="Upgrade MTA transport to hybrid PQC TLS key establishment (X25519MLKEM768)",
                priority="medium" if "KEX_CLASSICAL" in open_rules else "low",
                target_controls=["X25519MLKEM768", "RFC_8446_HYBRID_KEX"],
            ),
        ]

        return QuantumReadinessResponse(
            assessed_at=now,
            hndl_exposure_status=hndl_status,
            confidentiality_horizon_years=horizon_years,
            dependencies=dependencies,
            roadmap=roadmap,
        )
