"""Immutable assessment snapshot builder from tenant-scoped PostgreSQL state (REP-01)."""

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.tables import (
    ActionExecution,
    Approval,
    Asset,
    AuditLog,
    AuthorizedScope,
    Capture,
    Finding,
    NetworkSession,
    Organization,
    RemediationPlan,
    RiskAssessment,
    VerificationResult,
)
from app.reporting.redaction import redact_dict, redact_value

_CLASSICAL_TRANSPORT_RULES = frozenset(
    {
        "KEX_CLASSICAL",
        "TLS_DEPRECATED",
        "TLS_WEAK_CIPHER",
        "MAIL_PLAINTEXT",
        "STARTTLS_MISSING",
        "UPGRADE_MISSING",
        "CERT_INVALID",
        "KEX_NO_FS",
    }
)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.isoformat()


def _serialize_risk_assessment(row: RiskAssessment | None) -> dict[str, Any]:
    if row is None:
        return {
            "assessment_id": None,
            "assessed_at": None,
            "overall_status": "unknown",
            "coverage_ratio": 0.0,
            "weights_version": "unassessed",
            "dimensions": [],
            "critical_overrides": [],
        }

    dims: list[dict[str, Any]] = []
    raw_dims = row.dimension_scores or {}
    for name, payload in raw_dims.items():
        if isinstance(payload, dict):
            dims.append(
                {
                    "dimension": name,
                    "score": payload.get("score"),
                    "status": payload.get("status", "unknown"),
                    "coverage_ratio": payload.get("coverage_ratio", 0.0),
                    "unknown_fields": payload.get("unknown_fields", []),
                }
            )
        else:
            dims.append(
                {
                    "dimension": name,
                    "score": payload,
                    "status": "unknown" if payload is None else "partial",
                    "coverage_ratio": row.coverage_ratio,
                    "unknown_fields": [],
                }
            )

    if row.critical_overrides or any(d.get("status") == "failed" for d in dims):
        overall_status = "failed"
    elif all(d.get("status") == "unknown" for d in dims) or not dims:
        overall_status = "unknown"
    elif any(d.get("status") in {"unknown", "partial"} for d in dims):
        overall_status = "partial"
    else:
        overall_status = "verified"

    return {
        "assessment_id": str(row.id),
        "assessed_at": _iso(row.created_at),
        "overall_status": overall_status,
        "coverage_ratio": round(float(row.coverage_ratio), 3),
        "weights_version": row.weights_version,
        "dimensions": dims,
        "critical_overrides": list(row.critical_overrides or []),
    }


def _build_standards_mappings(findings: list[Finding]) -> list[dict[str, Any]]:
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    def _refs_for(rules: tuple[str, ...]) -> tuple[list[str], list[str]]:
        f_ids: list[str] = []
        e_ids: list[str] = []
        for rule in rules:
            for item in by_rule.get(rule, []):
                f_ids.append(str(item.id))
                for ev in item.evidence_ids or []:
                    if ev not in e_ids:
                        e_ids.append(str(ev))
        return f_ids, e_ids

    specs = [
        (
            "NIST FIPS 203 (2024)",
            "Section 4-7 — ML-KEM Key-Encapsulation Mechanism",
            ("KEX_CLASSICAL", "KEX_NO_FS"),
            "Maps hybrid/PQC key encapsulation readiness (ML-KEM-768 + X25519).",
        ),
        (
            "NIST FIPS 204 (2024)",
            "Section 5-6 — ML-DSA Digital Signature Standard",
            ("CERT_INVALID", "OBSERVABILITY_GAP"),
            "Maps post-quantum sender authentication and envelope signatures (ML-DSA-65).",
        ),
        (
            "IETF RFC 8446 (2018)",
            "Section 4 & Appendix B — TLS 1.3 Protocol & Cipher Suites",
            ("TLS_DEPRECATED", "TLS_WEAK_CIPHER", "KEX_CLASSICAL"),
            "Maps negotiated TLS transport protocol version and AEAD cipher requirements.",
        ),
        (
            "IETF RFC 3207 (2002)",
            "Section 4 — SMTP Service Extension for Secure SMTP over TLS (STARTTLS)",
            ("MAIL_PLAINTEXT", "STARTTLS_MISSING", "UPGRADE_MISSING"),
            "Maps mandatory transport upgrade and downgrade resistance checks.",
        ),
        (
            "IETF RFC 5321 (2008)",
            "Section 2 & 4 — Simple Mail Transfer Protocol",
            ("MAIL_PLAINTEXT", "STARTTLS_MISSING"),
            "Maps observed SMTP command sequences and relay transport context.",
        ),
    ]

    mappings: list[dict[str, Any]] = []
    for std, section, rules, note in specs:
        finding_ids, evidence_ids = _refs_for(rules)
        mappings.append(
            {
                "standard": std,
                "section": section,
                "mapped_rules": list(rules),
                "finding_ids": finding_ids,
                "evidence_ids": evidence_ids,
                "status": "affected" if finding_ids else "no_open_findings_or_unobserved",
                "missing_evidence": None if evidence_ids else "No supporting telemetry or capture evidence recorded for these rules in this snapshot.",
                "note": note,
                "attestation_disclaimer": "Engineering standards mapping only; does not constitute formal certification or audit attestation.",
            }
        )
    return mappings


def build_assessment_snapshot(
    db: Session,
    *,
    tenant_id: UUID,
    scope_id: UUID,
    actor_id: str,
    snapshot_label: str | None,
    correlation_id: str,
) -> dict[str, Any]:
    """Assemble a single immutable, redacted forensic & compliance snapshot for a tenant scope."""
    settings = get_settings()
    org = db.query(Organization).filter_by(id=tenant_id).first()
    scope = db.query(AuthorizedScope).filter_by(id=scope_id, tenant_id=tenant_id).first()

    assets = (
        db.query(Asset)
        .filter_by(tenant_id=tenant_id)
        .order_by(Asset.hostname.asc(), Asset.id.asc())
        .all()
    )
    captures = (
        db.query(Capture)
        .filter_by(tenant_id=tenant_id, scope_id=scope_id)
        .order_by(Capture.created_at.asc(), Capture.id.asc())
        .all()
    )
    capture_ids = [c.id for c in captures]

    # Prefer captures under this scope, while preserving tenant sessions if captures are absent.
    session_query = db.query(NetworkSession).filter_by(tenant_id=tenant_id)
    if capture_ids:
        session_query = session_query.filter(NetworkSession.capture_id.in_(capture_ids))
    sessions = session_query.order_by(
        NetworkSession.observed_at.asc(), NetworkSession.id.asc()
    ).all()

    findings = (
        db.query(Finding)
        .filter_by(tenant_id=tenant_id)
        .order_by(Finding.observed_at.desc(), Finding.id.asc())
        .all()
    )

    assessments = (
        db.query(RiskAssessment)
        .filter_by(tenant_id=tenant_id)
        .order_by(RiskAssessment.created_at.asc(), RiskAssessment.id.asc())
        .all()
    )
    scope_assessments = [a for a in assessments if a.scope_id == scope_id] or assessments
    before_assessment = scope_assessments[0] if scope_assessments else None
    after_assessment = scope_assessments[-1] if scope_assessments else None

    plans = (
        db.query(RemediationPlan)
        .filter_by(tenant_id=tenant_id)
        .order_by(RemediationPlan.created_at.asc(), RemediationPlan.id.asc())
        .all()
    )
    approvals = (
        db.query(Approval)
        .filter_by(tenant_id=tenant_id)
        .order_by(Approval.created_at.asc(), Approval.id.asc())
        .all()
    )
    actions = (
        db.query(ActionExecution)
        .filter_by(tenant_id=tenant_id)
        .order_by(ActionExecution.created_at.asc(), ActionExecution.id.asc())
        .all()
    )
    verifications = (
        db.query(VerificationResult)
        .filter(
            VerificationResult.tenant_id == tenant_id,
            VerificationResult.verifier_actor != "baseline-snapshot",
        )
        .order_by(VerificationResult.created_at.asc(), VerificationResult.id.asc())
        .all()
    )
    audit_rows = (
        db.query(AuditLog)
        .filter_by(tenant_id=tenant_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(100)
        .all()
    )

    crypto_inventory: dict[str, dict[str, Any]] = {}
    session_items: list[dict[str, Any]] = []
    for s in sessions:
        tls = redact_dict(s.tls_fields)
        tls_ver = tls.get("tls_version")
        cipher = tls.get("cipher_suite")
        group = tls.get("negotiated_group")
        unknown_fields = list(tls.get("unknown_fields") or [])
        for algo in (tls_ver, cipher, group):
            if algo:
                key = str(algo)
                entry = crypto_inventory.setdefault(
                    key, {"algorithm": key, "sessions": 0, "observation_source": "observed"}
                )
                entry["sessions"] += 1

        session_items.append(
            {
                "id": str(s.id),
                "capture_id": str(s.capture_id),
                "asset_id": str(s.asset_id) if s.asset_id else None,
                "stream_id": s.stream_id,
                "src_ip": s.src_ip,
                "dst_ip": s.dst_ip,
                "dst_port": s.dst_port,
                "protocol": s.protocol,
                "visibility": s.visibility,
                "observation_source": "observed",
                "observed_at": _iso(s.observed_at),
                "tls_version": tls_ver,
                "cipher_suite": cipher,
                "negotiated_group": group,
                "sni": tls.get("sni"),
                "cert_status": tls.get("cert_status", "unknown"),
                "unknown_fields": unknown_fields,
                "unknown_reason": tls.get("unknown_reason"),
            }
        )

    finding_items: list[dict[str, Any]] = []
    residual_risks: list[dict[str, Any]] = []
    for f in findings:
        details = redact_dict(f.details)
        item = {
            "id": str(f.id),
            "asset_id": str(f.asset_id) if f.asset_id else None,
            "session_id": str(f.session_id) if f.session_id else None,
            "rule_id": f.rule_id,
            "rule_version": f.rule_version,
            "category": f.category,
            "severity": f.severity,
            "status": f.status,
            "confidence": f.confidence,
            "visibility": f.visibility,
            "observation_source": "observed" if f.visibility == "verified" else "inferred_or_unknown",
            "evidence_ids": list(f.evidence_ids or []),
            "recommendation_ids": list(f.recommendation_ids or []),
            "unknown_reason": details.get("unknown_reason"),
            "observed_at": _iso(f.observed_at),
            "details": details,
        }
        finding_items.append(item)
        if f.status == "open" and (f.rule_id in _CLASSICAL_TRANSPORT_RULES or f.rule_id == "OBSERVABILITY_GAP"):
            residual_risks.append(
                {
                    "finding_id": str(f.id),
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "status": f.status,
                    "reason": (
                        "Open classical transport/KEX finding remains open even when application-layer PQC (HYBRID_PQC_V1) is active."
                        if f.rule_id in _CLASSICAL_TRANSPORT_RULES
                        else (details.get("unknown_reason") or "Passive capture observability limitation.")
                    ),
                }
            )

    custody_events = [
        {
            "id": str(a.id),
            "actor_id": a.actor_id,
            "action": a.action,
            "resource": a.resource,
            "outcome": a.outcome,
            "correlation_id": a.correlation_id,
            "timestamp": _iso(a.created_at),
            "details": redact_dict(a.details),
        }
        for a in audit_rows
    ]

    evidence_manifest: list[dict[str, Any]] = []
    for c in captures:
        evidence_manifest.append(
            {
                "evidence_id": f"capture:{c.id}",
                "artifact_type": "pcap_capture",
                "sha256": c.sha256,
                "size_bytes": c.size_bytes,
                "timestamp": _iso(c.created_at),
                "storage_locator": c.object_key,
                "actor": actor_id,
                "chain_of_custody": [
                    f"uploaded:{c.filename} ({c.status}, visibility={c.visibility})"
                ],
            }
        )
    for v in verifications:
        evidence_manifest.append(
            {
                "evidence_id": f"verification:{v.id}",
                "artifact_type": "verification_record",
                "sha256": "derived-db-record",
                "size_bytes": len(str(v.after_state)),
                "timestamp": _iso(v.created_at),
                "storage_locator": f"verification_results:{v.id}",
                "actor": v.verifier_actor,
                "chain_of_custody": [f"verdict={v.verdict}", *(v.evidence_ids or [])],
            }
        )

    snapshot: dict[str, Any] = {
        "title": "CipherIQ Post-Quantum Readiness & Forensic Evidence Report",
        "report_schema_version": "1.0",
        "generated_at": _iso(datetime.now(timezone.utc)),
        "snapshot_label": snapshot_label,
        "correlation_id": correlation_id,
        "generated_by": actor_id,
        "execution_mode": "lab_synthetic" if settings.lab_mode else "live",
        "tenant": {
            "id": str(tenant_id),
            "slug": org.slug if org else str(tenant_id),
            "name": org.name if org else f"Tenant {str(tenant_id)[:8]}",
        },
        "scope": {
            "id": str(scope_id),
            "name": scope.name if scope else "unknown-scope",
            "allowed_targets": list(scope.allowed_targets) if scope else [],
            "purpose": scope.purpose if scope else "Authorized assessment",
            "approver_id": scope.approver_id if scope else "unknown",
            "version": scope.version if scope else 1,
            "expires_at": _iso(scope.expires_at) if scope else None,
        },
        "versions": {
            "software_version": settings.app_version,
            "rules_version": "1.0.0",
            "risk_weights_version": after_assessment.weights_version if after_assessment else "risk-weights-v1.0.0",
            "knowledge_base_version": "kb-v1.0",
            "model_profile": settings.llm_model if settings.llm_api_key else "deterministic-no-llm",
        },
        "captures": [
            {
                "id": str(c.id),
                "filename": c.filename,
                "sha256": c.sha256,
                "size_bytes": c.size_bytes,
                "status": c.status,
                "visibility": c.visibility,
                "created_at": _iso(c.created_at),
            }
            for c in captures
        ],
        "assets": [
            {
                "id": str(a.id),
                "hostname": a.hostname,
                "kind": a.kind,
                "criticality": a.criticality,
                "confidentiality_years": a.confidentiality_years,
                "metadata": redact_dict(a.extra_metadata),
            }
            for a in assets
        ],
        "sessions": session_items,
        "crypto_inventory": list(crypto_inventory.values()),
        "findings": finding_items,
        "posture": {
            "before": _serialize_risk_assessment(before_assessment),
            "after": _serialize_risk_assessment(after_assessment),
        },
        "remediation": {
            "plans": [
                {
                    "id": str(p.id),
                    "plan_hash": p.plan_hash,
                    "policy_version": p.policy_version,
                    "status": p.status,
                    "finding_ids": list(p.finding_ids or []),
                    "target_asset_ids": list(p.target_asset_ids or []),
                    "actions": redact_value(p.actions or []),
                    "created_at": _iso(p.created_at),
                }
                for p in plans
            ],
            "approvals": [
                {
                    "id": str(ap.id),
                    "plan_id": str(ap.plan_id),
                    "plan_hash": ap.plan_hash,
                    "actor_id": ap.actor_id,
                    "decision": ap.decision,
                    "reason": ap.reason,
                    "created_at": _iso(ap.created_at),
                }
                for ap in approvals
            ],
            "action_executions": [
                {
                    "id": str(ex.id),
                    "plan_id": str(ex.plan_id),
                    "approval_id": str(ex.approval_id),
                    "status": ex.status,
                    "receipt": redact_dict(ex.receipt),
                    "created_at": _iso(ex.created_at),
                }
                for ex in actions
            ],
        },
        "verification": [
            {
                "id": str(v.id),
                "action_id": str(v.action_id),
                "verdict": v.verdict,
                "before_state": redact_dict(v.before_state),
                "after_state": redact_dict(v.after_state),
                "evidence_ids": list(v.evidence_ids or []),
                "verifier_actor": v.verifier_actor,
                "created_at": _iso(v.created_at),
            }
            for v in verifications
        ],
        "residual_risks": residual_risks,
        "standards_mappings": _build_standards_mappings(findings),
        "limitations": [
            "Passive TLS 1.3 captures cannot decrypt server certificates or application payloads; missing fields are reported as unknown rather than scored 100%.",
            "Central control plane never receives email bodies or endpoint private keys; endpoint telemetry is metadata-only.",
            "Application-layer PQC (HYBRID_PQC_V1) protects message confidentiality and integrity end-to-end, but classical transport KEX findings remain open unless MTA transport TLS is upgraded separately.",
            "Standards mappings provide engineering traceability and do not constitute formal regulatory certification or audit attestation.",
        ],
        "evidence_manifest": evidence_manifest,
        "chain_of_custody": custody_events,
    }

    sanitized = redact_dict(snapshot, max_str_len=4000)
    return sanitized
