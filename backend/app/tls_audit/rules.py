"""Deterministic 9-rule TLS & Mail Forensics auditor (M02)."""

from dataclasses import dataclass, field
from typing import Any

from app.tls_audit.iana_registry import (
    REGISTRY_VERSION,
    lookup_cipher_suite,
    lookup_named_group,
    lookup_tls_version,
)

RULE_VERSION = "1.0.0"


@dataclass
class EvaluatedFinding:
    rule_id: str
    rule_version: str
    category: str
    severity: str
    status: str
    confidence: float
    visibility: str
    recommendation_ids: list[str]
    evidence_ids: list[str] = field(default_factory=list)
    unknown_reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def evaluate_session_rules(
    *,
    stream_id: str,
    protocol: str,
    visibility: str,
    tls_fields: dict[str, Any],
    evidence_refs: list[str],
) -> list[EvaluatedFinding]:
    """Evaluate all 9 deterministic rules from docs/specs/forensics.md on one session."""
    findings: list[EvaluatedFinding] = []
    tls_observed = bool(tls_fields.get("tls_observed"))
    tls_version_code: int | None = tls_fields.get("tls_version_code")
    tls_version_name: str | None = tls_fields.get("tls_version")
    cipher_code: int | None = tls_fields.get("cipher_suite_code")
    group_code: int | None = tls_fields.get("negotiated_group_code")
    offered_groups: list[int] = list(tls_fields.get("offered_groups_codes") or [])

    version_info = lookup_tls_version(tls_version_code)
    cipher_info = lookup_cipher_suite(cipher_code)
    group_info = lookup_named_group(group_code)

    # 1. TLS_DEPRECATED
    if tls_observed and version_info is not None and version_info.deprecated:
        findings.append(
            EvaluatedFinding(
                rule_id="TLS_DEPRECATED",
                rule_version=RULE_VERSION,
                category="transport",
                severity="critical",
                status="open",
                confidence=1.0,
                visibility="verified",
                recommendation_ids=["REC-TLS-13-UPGRADE"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "tls_version": version_info.name,
                    "registry_version": REGISTRY_VERSION,
                },
            )
        )

    # 2. TLS_WEAK_CIPHER
    if tls_observed and cipher_info is not None and cipher_info.weak:
        findings.append(
            EvaluatedFinding(
                rule_id="TLS_WEAK_CIPHER",
                rule_version=RULE_VERSION,
                category="transport",
                severity="high",
                status="open",
                confidence=1.0,
                visibility="verified",
                recommendation_ids=["REC-AEAD-CIPHER"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "cipher_suite": cipher_info.name,
                    "registry_version": REGISTRY_VERSION,
                },
            )
        )

    # 3. MAIL_PLAINTEXT
    if bool(tls_fields.get("plaintext_mail_observed")):
        findings.append(
            EvaluatedFinding(
                rule_id="MAIL_PLAINTEXT",
                rule_version=RULE_VERSION,
                category="transport",
                severity="critical",
                status="open",
                confidence=1.0,
                visibility="verified",
                recommendation_ids=["REC-ENFORCE-STARTTLS", "REC-ENABLE-HYBRID-PQC"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "protocol": protocol,
                    "mail_commands_seen": tls_fields.get("mail_commands_seen", []),
                    "content_redacted": True,
                },
            )
        )

    # 4. UPGRADE_MISSING
    is_mail_proto = protocol.startswith(("SMTP", "IMAP", "POP3"))
    starttls_failed = bool(tls_fields.get("starttls_advertised")) and not tls_observed
    no_tls_on_mail = is_mail_proto and not tls_observed
    if starttls_failed or no_tls_on_mail:
        findings.append(
            EvaluatedFinding(
                rule_id="UPGRADE_MISSING",
                rule_version=RULE_VERSION,
                category="transport",
                severity="high",
                status="open",
                confidence=0.95,
                visibility="verified",
                recommendation_ids=["REC-ENFORCE-STARTTLS"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "protocol": protocol,
                    "starttls_advertised": bool(tls_fields.get("starttls_advertised")),
                    "starttls_requested": bool(tls_fields.get("starttls_requested")),
                },
            )
        )

    # 5. CERT_INVALID
    cert_status = tls_fields.get("cert_status")
    if cert_status == "invalid":
        findings.append(
            EvaluatedFinding(
                rule_id="CERT_INVALID",
                rule_version=RULE_VERSION,
                category="identity",
                severity="critical",
                status="open",
                confidence=1.0,
                visibility="verified",
                recommendation_ids=["REC-REPLACE-CERT"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "cert_errors": tls_fields.get("cert_errors", []),
                    "subject_cn": tls_fields.get("cert_subject_cn"),
                },
            )
        )

    # 6. KEX_NO_FS
    if tls_observed and cipher_info is not None and not cipher_info.forward_secrecy:
        findings.append(
            EvaluatedFinding(
                rule_id="KEX_NO_FS",
                rule_version=RULE_VERSION,
                category="key_exchange",
                severity="high",
                status="open",
                confidence=1.0,
                visibility="verified",
                recommendation_ids=["REC-ENABLE-FS-ECDHE"],
                evidence_ids=list(evidence_refs),
                details={
                    "stream_id": stream_id,
                    "cipher_suite": cipher_info.name,
                    "kex_family": cipher_info.kex_family,
                },
            )
        )

    # 7. KEX_CLASSICAL & 8. HYBRID_KEX_OBSERVED
    if tls_observed:
        effective_group = group_info
        if effective_group is None and tls_version_name == "TLSv1.3" and len(offered_groups) == 1:
            effective_group = lookup_named_group(offered_groups[0])

        if effective_group is not None and effective_group.quantum_safe_hybrid:
            findings.append(
                EvaluatedFinding(
                    rule_id="HYBRID_KEX_OBSERVED",
                    rule_version=RULE_VERSION,
                    category="key_exchange",
                    severity="info",
                    status="resolved",
                    confidence=1.0,
                    visibility="verified",
                    recommendation_ids=[],
                    evidence_ids=list(evidence_refs),
                    details={
                        "stream_id": stream_id,
                        "negotiated_group": effective_group.name,
                        "registry_version": REGISTRY_VERSION,
                    },
                )
            )
        else:
            is_classical_group = effective_group is not None and effective_group.classical_only
            is_classical_cipher = cipher_info is not None and cipher_info.kex_family in {
                "ecdhe",
                "dhe",
                "rsa_static",
            }
            if is_classical_group or is_classical_cipher:
                findings.append(
                    EvaluatedFinding(
                        rule_id="KEX_CLASSICAL",
                        rule_version=RULE_VERSION,
                        category="quantum_exposure",
                        severity="medium",
                        status="open",
                        confidence=1.0,
                        visibility="verified",
                        recommendation_ids=["REC-ENABLE-HYBRID-PQC", "REC-HYBRID-TLS-ROADMAP"],
                        evidence_ids=list(evidence_refs),
                        details={
                            "stream_id": stream_id,
                            "tls_version": tls_version_name,
                            "negotiated_group": effective_group.name if effective_group else None,
                            "cipher_suite": cipher_info.name if cipher_info else None,
                            "hndl_indicator": True,
                        },
                    )
                )

    # 9. OBSERVABILITY_GAP
    unknown_fields: list[str] = list(tls_fields.get("unknown_fields") or [])
    if visibility in {"partial", "unknown"} or unknown_fields:
        reason = tls_fields.get("unknown_reason") or (
            "Passive capture cannot inspect encrypted TLS 1.3 certificate or payload"
            if tls_version_name == "TLSv1.3"
            else "Incomplete or missing handshake visibility in passive capture"
        )
        findings.append(
            EvaluatedFinding(
                rule_id="OBSERVABILITY_GAP",
                rule_version=RULE_VERSION,
                category="observability",
                severity="info",
                status="open",
                confidence=1.0,
                visibility="unknown",
                recommendation_ids=["REC-ACTIVE-PROBE-AUTH"],
                evidence_ids=list(evidence_refs),
                unknown_reason=str(reason),
                details={
                    "stream_id": stream_id,
                    "unknown_fields": unknown_fields,
                    "tls_version": tls_version_name,
                },
            )
        )

    return findings
