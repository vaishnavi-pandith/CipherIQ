"""Lean 20-table authoritative PostgreSQL ORM schema for CipherIQ."""

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantScopedMixin, utcnow


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[UUID] = mapped_column(sa.Uuid(as_uuid=True), primary_key=True, default=uuid4)
    slug: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    retention_days: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=90)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, default=utcnow
    )


class User(TenantScopedMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "external_subject", name="uq_users_tenant_subject"),
    )

    external_subject: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    email: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    role: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=True)


class AuthorizedScope(TenantScopedMixin, Base):
    __tablename__ = "authorized_scopes"

    name: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    allowed_targets: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    purpose: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    approver_id: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    version: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)


class Asset(TenantScopedMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "hostname", "kind", name="uq_assets_tenant_host_kind"),
    )

    kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    hostname: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    criticality: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="high")
    confidentiality_years: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=10)
    extra_metadata: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)


class Capture(TenantScopedMixin, Base):
    __tablename__ = "captures"
    __table_args__ = (
        sa.Index("ix_captures_tenant_status", "tenant_id", "status"),
    )

    scope_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("authorized_scopes.id"), nullable=False
    )
    filename: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    object_key: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="accepted")
    visibility: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="tenant")


class NetworkSession(TenantScopedMixin, Base):
    __tablename__ = "network_sessions"
    __table_args__ = (
        sa.UniqueConstraint("capture_id", "stream_id", name="uq_sessions_capture_stream"),
        sa.Index("ix_sessions_tenant_observed", "tenant_id", "observed_at"),
    )

    capture_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("captures.id"), nullable=False
    )
    asset_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("assets.id"), nullable=True
    )
    stream_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    src_ip: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    dst_ip: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    tls_fields: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    visibility: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="partial")
    observed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, default=utcnow
    )


class Finding(TenantScopedMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        sa.Index("ix_findings_tenant_status_sev", "tenant_id", "status", "severity"),
    )

    asset_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("assets.id"), nullable=True
    )
    session_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("network_sessions.id"), nullable=True
    )
    rule_id: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    category: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    severity: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="open")
    confidence: Mapped[float] = mapped_column(sa.Float, nullable=False, default=1.0)
    visibility: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="verified")
    evidence_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    recommendation_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    details: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    observed_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, default=utcnow
    )


class RiskAssessment(TenantScopedMixin, Base):
    __tablename__ = "risk_assessments"

    scope_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("authorized_scopes.id"), nullable=True
    )
    asset_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("assets.id"), nullable=True
    )
    dimension_scores: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    coverage_ratio: Mapped[float] = mapped_column(sa.Float, nullable=False, default=0.0)
    weights_version: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="v1")
    critical_overrides: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    findings_refs: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)


class Identity(TenantScopedMixin, Base):
    __tablename__ = "identities"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "email", "key_epoch", name="uq_identities_email_epoch"),
    )

    email: Mapped[str] = mapped_column(sa.String(255), nullable=False, index=True)
    profile: Mapped[str] = mapped_column(sa.String(64), nullable=False, default="HYBRID_PQC_V1")
    fingerprint: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    public_bundle: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False)
    key_epoch: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="active")
    revocation_reason: Mapped[str | None] = mapped_column(sa.String(255), nullable=True)


class SecurityPolicy(TenantScopedMixin, Base):
    __tablename__ = "security_policies"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "name", "version", name="uq_policies_tenant_name_ver"),
    )

    name: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    subject: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    version: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    conditions: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="draft")


class AgentRun(TenantScopedMixin, Base):
    __tablename__ = "agent_runs"

    scope_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("authorized_scopes.id"), nullable=False
    )
    objective: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    target_asset_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    stage: Mapped[str] = mapped_column(sa.String(64), nullable=False, default="queued")
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="queued")
    budget: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    checkpoint_ref: Mapped[str | None] = mapped_column(sa.String(255), nullable=True)
    revision: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)


class AgentEvent(TenantScopedMixin, Base):
    __tablename__ = "agent_events"
    __table_args__ = (
        sa.UniqueConstraint("run_id", "seq", name="uq_agent_events_run_seq"),
    )

    run_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("agent_runs.id"), nullable=False
    )
    seq: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    agent_name: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    redacted_details: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)


class RemediationPlan(TenantScopedMixin, Base):
    __tablename__ = "remediation_plans"

    run_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("agent_runs.id"), nullable=True
    )
    target_asset_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    finding_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    actions: Mapped[list[dict[str, Any]]] = mapped_column(sa.JSON, nullable=False, default=list)
    policy_version: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    plan_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="proposed")
    expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)


class Approval(TenantScopedMixin, Base):
    __tablename__ = "approvals"

    plan_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("remediation_plans.id"), nullable=False
    )
    plan_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    actor_id: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    decision: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(500), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)


class ActionExecution(TenantScopedMixin, Base):
    __tablename__ = "action_executions"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_actions_tenant_idem"),
    )

    plan_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("remediation_plans.id"), nullable=False
    )
    approval_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("approvals.id"), nullable=False
    )
    idempotency_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="queued")
    receipt: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)


class VerificationResult(TenantScopedMixin, Base):
    __tablename__ = "verification_results"

    action_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("action_executions.id"), nullable=False
    )
    verdict: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="unknown")
    before_state: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    after_state: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    evidence_ids: Mapped[list[str]] = mapped_column(sa.JSON, nullable=False, default=list)
    verifier_actor: Mapped[str] = mapped_column(sa.String(200), nullable=False)


class OutboxEvent(TenantScopedMixin, Base):
    __tablename__ = "outbox_events"
    __table_args__ = (
        sa.Index("ix_outbox_publish_state", "publish_state", "created_at"),
    )

    event_id: Mapped[UUID] = mapped_column(sa.Uuid(as_uuid=True), nullable=False, unique=True)
    schema_version: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="1.0")
    event_type: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(sa.Uuid(as_uuid=True), nullable=False)
    revision: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    correlation_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    actor_id: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    publish_state: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="pending")
    occurred_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, default=utcnow
    )


class Report(TenantScopedMixin, Base):
    __tablename__ = "reports"

    scope_id: Mapped[UUID] = mapped_column(
        sa.Uuid(as_uuid=True), sa.ForeignKey("authorized_scopes.id"), nullable=False
    )
    report_format: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)
    object_key: Mapped[str | None] = mapped_column(sa.String(512), nullable=True)
    object_sha256: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="queued")


class AuditLog(TenantScopedMixin, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        sa.Index("ix_audit_tenant_created", "tenant_id", "created_at"),
    )

    actor_id: Mapped[str] = mapped_column(sa.String(200), nullable=False)
    action: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    resource: Mapped[str] = mapped_column(sa.String(255), nullable=False)
    outcome: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    correlation_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(sa.JSON, nullable=False, default=dict)


class Job(TenantScopedMixin, Base):
    __tablename__ = "jobs"
    __table_args__ = (
        sa.Index("ix_jobs_tenant_status", "tenant_id", "status"),
    )

    kind: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="queued")
    progress: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    idempotency_key: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    resource_id: Mapped[UUID | None] = mapped_column(sa.Uuid(as_uuid=True), nullable=True)
    error_code: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
