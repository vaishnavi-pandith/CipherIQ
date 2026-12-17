"""Versioned deny-wins, fail-closed Policy Engine and signed endpoint snapshot builder (POL-01)."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext
from app.core.config import get_settings
from app.core.errors import AppError
from app.models.tables import Approval, AuditLog, RemediationPlan, SecurityPolicy
from app.outbox import emit_outbox_event
from app.schemas.policy import PolicyActivateRequest, PolicyDraftRequest

ALLOWED_EFFECTS: frozenset[str] = frozenset({"allow", "deny"})
ALLOWED_APPROVAL_MODES: frozenset[str] = frozenset({"human_required", "preauthorized"})
ALLOWED_POLICY_PROFILES: frozenset[str] = frozenset({"HYBRID_PQC_V1", "CLASSICAL_LEGACY"})
ALLOWED_TLS_MINS: frozenset[str] = frozenset({"1.2", "1.3"})


@dataclass(frozen=True)
class PolicyDecision:
    """Deterministic policy evaluation verdict (never relies on LLM authority)."""

    decision: str  # "allow" | "deny" | "hold"
    reason: str
    matched_policy_ids: list[str] = field(default_factory=list)
    effective_policy_version: int = 0
    fail_closed: bool = True


def _parse_iso_datetime(raw: Any) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Timestamp must be an ISO-8601 string")
    normalized = raw.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def validate_conditions(conditions: dict[str, Any]) -> dict[str, Any]:
    """Validate policy condition schema and fail with 422 on invalid fields."""
    effect = str(conditions.get("effect", "allow")).lower()
    if effect not in ALLOWED_EFFECTS:
        raise AppError(
            status_code=422,
            code="INVALID_POLICY_CONDITIONS",
            message=f"Policy effect '{effect}' must be one of {sorted(ALLOWED_EFFECTS)}",
        )

    approval_mode = str(conditions.get("approval_mode", "human_required")).lower()
    if approval_mode not in ALLOWED_APPROVAL_MODES:
        raise AppError(
            status_code=422,
            code="INVALID_POLICY_CONDITIONS",
            message=f"Invalid approval_mode '{approval_mode}'",
        )

    req_profile = conditions.get("required_profile")
    if req_profile is not None and req_profile not in ALLOWED_POLICY_PROFILES:
        raise AppError(
            status_code=422,
            code="INVALID_POLICY_CONDITIONS",
            message=f"Unsupported required_profile '{req_profile}'",
        )

    min_tls = conditions.get("min_tls_version")
    if min_tls is not None and str(min_tls) not in ALLOWED_TLS_MINS:
        raise AppError(
            status_code=422,
            code="INVALID_POLICY_CONDITIONS",
            message=f"Unsupported min_tls_version '{min_tls}'",
        )

    precedence = conditions.get("precedence", 100)
    if not isinstance(precedence, int) or isinstance(precedence, bool) or precedence < 0:
        raise AppError(
            status_code=422,
            code="INVALID_POLICY_CONDITIONS",
            message="Policy precedence must be a non-negative integer",
        )

    if "expires_at" in conditions and conditions["expires_at"] is not None:
        try:
            _parse_iso_datetime(conditions["expires_at"])
        except ValueError as exc:
            raise AppError(
                status_code=422,
                code="INVALID_POLICY_CONDITIONS",
                message="Invalid ISO-8601 expires_at timestamp in policy conditions",
            ) from exc

    normalized = dict(conditions)
    normalized["effect"] = effect
    normalized["approval_mode"] = approval_mode
    normalized["precedence"] = precedence
    return normalized


class PolicyEngine:
    """Authoritative server-side policy engine implementing PolicyService protocol."""

    def compute_plan_hash(self, *, plan_payload: dict[str, Any]) -> str:
        """Return deterministic SHA-256 hash of canonical remediation plan JSON."""
        canonical = json.dumps(plan_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def authorize_execution(
        self,
        *,
        tenant_id: UUID,
        plan_id: UUID,
        plan_hash: str,
        approval_id: UUID,
        actor_id: str,
        db: Session | None = None,
    ) -> bool:
        """Validate RBAC/scope/approval/expiry and exact plan_hash match (fail-closed)."""
        if db is None:
            return False
        plan = (
            db.query(RemediationPlan)
            .filter(RemediationPlan.tenant_id == tenant_id, RemediationPlan.id == plan_id)
            .first()
        )
        approval = (
            db.query(Approval)
            .filter(Approval.tenant_id == tenant_id, Approval.id == approval_id)
            .first()
        )
        if plan is None or approval is None:
            return False
        if approval.plan_id != plan.id or approval.decision != "approved":
            return False
        if not hmac.compare_digest(plan.plan_hash, plan_hash):
            return False
        if not hmac.compare_digest(approval.plan_hash, plan_hash):
            return False
        now = datetime.now(timezone.utc)
        plan_exp = plan.expires_at if plan.expires_at.tzinfo else plan.expires_at.replace(tzinfo=timezone.utc)
        app_exp = (
            approval.expires_at
            if approval.expires_at.tzinfo
            else approval.expires_at.replace(tzinfo=timezone.utc)
        )
        if plan_exp <= now or app_exp <= now:
            return False
        # High-impact actions cannot be self-approved by the same actor executing them.
        return approval.actor_id != actor_id

    def create_draft(
        self,
        db: Session,
        *,
        auth: AuthContext,
        body: PolicyDraftRequest,
        idempotency_key: str | None = None,
    ) -> SecurityPolicy:
        """Create a new versioned draft policy within the authenticated tenant."""
        normalized_conditions = validate_conditions(body.conditions)

        if idempotency_key:
            idem_res = f"policy_draft_idem:{idempotency_key}"
            prior = (
                db.query(AuditLog)
                .filter(
                    AuditLog.tenant_id == auth.tenant_id,
                    AuditLog.action == "policy.draft_created",
                    AuditLog.resource == idem_res,
                )
                .first()
            )
            if prior is not None:
                if prior.details.get("name") != body.name or prior.details.get("subject") != body.subject:
                    raise AppError(
                        status_code=409,
                        code="IDEMPOTENCY_CONFLICT",
                        message="Idempotency-Key reused with different policy draft payload",
                    )
                existing_pol = (
                    db.query(SecurityPolicy)
                    .filter(
                        SecurityPolicy.tenant_id == auth.tenant_id,
                        SecurityPolicy.id == UUID(str(prior.details["policy_id"])),
                    )
                    .first()
                )
                if existing_pol is not None:
                    return existing_pol

        max_ver = (
            db.query(func.max(SecurityPolicy.version))
            .filter(
                SecurityPolicy.tenant_id == auth.tenant_id,
                SecurityPolicy.name == body.name,
            )
            .scalar()
        )
        next_version = int(max_ver or 0) + 1

        policy = SecurityPolicy(
            tenant_id=auth.tenant_id,
            name=body.name,
            subject=body.subject,
            version=next_version,
            conditions=normalized_conditions,
            status="draft",
        )
        db.add(policy)
        db.flush()

        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action="policy.draft_created",
                resource=f"policy_draft_idem:{idempotency_key}" if idempotency_key else f"policy:{policy.id}",
                outcome="success",
                correlation_id=auth.request_id,
                details={
                    "policy_id": str(policy.id),
                    "name": body.name,
                    "subject": body.subject,
                    "version": next_version,
                },
            )
        )
        db.commit()
        db.refresh(policy)
        return policy

    def list_policies(
        self,
        db: Session,
        *,
        auth: AuthContext,
        status: str | None = None,
        subject: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[SecurityPolicy], int]:
        """List policies scoped strictly to auth.tenant_id."""
        query = db.query(SecurityPolicy).filter(SecurityPolicy.tenant_id == auth.tenant_id)
        if status:
            query = query.filter(SecurityPolicy.status == status)
        if subject:
            query = query.filter(SecurityPolicy.subject == subject)
        total = query.count()
        items = (
            query.order_by(SecurityPolicy.created_at.desc(), SecurityPolicy.version.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return items, total

    def activate_policy(
        self,
        db: Session,
        *,
        auth: AuthContext,
        policy_id: UUID,
        body: PolicyActivateRequest,
    ) -> SecurityPolicy:
        """Activate a draft policy version atomically, archiving prior active policies for subject."""
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.tenant_id == auth.tenant_id, SecurityPolicy.id == policy_id)
            .first()
        )
        if policy is None:
            raise AppError(
                status_code=404,
                code="POLICY_NOT_FOUND",
                message=f"Policy {policy_id} not found",
            )
        if policy.version != body.expected_version:
            raise AppError(
                status_code=409,
                code="VERSION_CONFLICT",
                message=f"Expected version {body.expected_version}, policy is version {policy.version}",
            )
        if policy.status == "archived":
            raise AppError(
                status_code=409,
                code="VERSION_CONFLICT",
                message="Archived policy version cannot be reactivated; create a new draft",
            )

        conditions = validate_conditions(policy.conditions)
        if conditions.get("expires_at"):
            exp_dt = _parse_iso_datetime(conditions["expires_at"])
            if exp_dt <= datetime.now(timezone.utc):
                raise AppError(
                    status_code=422,
                    code="POLICY_EXPIRED",
                    message="Cannot activate a policy whose expires_at is already in the past",
                )

        if policy.status == "active":
            return policy

        # Archive prior active policy for same tenant + subject + effect so deny rules can coexist if named separately
        prior_actives = (
            db.query(SecurityPolicy)
            .filter(
                SecurityPolicy.tenant_id == auth.tenant_id,
                SecurityPolicy.subject == policy.subject,
                SecurityPolicy.status == "active",
                SecurityPolicy.id != policy.id,
            )
            .all()
        )
        for prior in prior_actives:
            prior_effect = str(prior.conditions.get("effect", "allow")).lower()
            new_effect = str(conditions.get("effect", "allow")).lower()
            if prior_effect == new_effect:
                prior.status = "archived"

        policy.status = "active"

        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action="policy.activated",
                resource=f"policy:{policy.id}",
                outcome="success",
                correlation_id=auth.request_id,
                details={
                    "policy_id": str(policy.id),
                    "name": policy.name,
                    "subject": policy.subject,
                    "version": policy.version,
                    "approval_id": str(body.approval_id) if body.approval_id else None,
                },
            )
        )
        emit_outbox_event(
            db,
            tenant_id=auth.tenant_id,
            event_type="policy.activated",
            aggregate_id=policy.id,
            revision=policy.version,
            actor_id=auth.actor_id,
            correlation_id=auth.request_id,
            payload={
                "policy_id": str(policy.id),
                "name": policy.name,
                "subject": policy.subject,
                "version": policy.version,
                "status": "active",
                "effect": conditions["effect"],
            },
        )
        db.commit()
        db.refresh(policy)
        return policy

    def evaluate_policy(
        self,
        db: Session,
        *,
        tenant_id: UUID,
        subject: str,
        requested_profile: str | None = None,
        recipient_compatible: bool = True,
        action_type: str | None = None,
        target: str | None = None,
        now: datetime | None = None,
    ) -> PolicyDecision:
        """Evaluate active tenant policies using strict deny-wins & fail-closed semantics."""
        current_time = now or datetime.now(timezone.utc)
        candidates = (
            db.query(SecurityPolicy)
            .filter(
                SecurityPolicy.tenant_id == tenant_id,
                SecurityPolicy.status == "active",
                SecurityPolicy.subject.in_([subject, "*"]),
            )
            .all()
        )

        unexpired: list[SecurityPolicy] = []
        for pol in candidates:
            exp_raw = pol.conditions.get("expires_at")
            if exp_raw is not None:
                try:
                    if _parse_iso_datetime(exp_raw) <= current_time:
                        continue
                except ValueError:
                    continue
            unexpired.append(pol)

        if not unexpired:
            return PolicyDecision(
                decision="deny",
                reason="NO_ACTIVE_POLICY_FAIL_CLOSED",
                matched_policy_ids=[],
                effective_policy_version=0,
                fail_closed=True,
            )

        # Sort highest precedence first, then highest version
        unexpired.sort(
            key=lambda p: (
                int(p.conditions.get("precedence", 100)),
                p.version,
            ),
            reverse=True,
        )
        matched_ids = [str(p.id) for p in unexpired]
        top_version = max(p.version for p in unexpired)

        # 1. Deny wins across all matching unexpired policies
        deny_matches: list[SecurityPolicy] = []
        for pol in unexpired:
            cond = pol.conditions
            if str(cond.get("effect", "allow")).lower() == "deny":
                deny_matches.append(pol)
                continue
            if action_type and action_type in cond.get("denied_actions", []):
                deny_matches.append(pol)
                continue
            if target and target in cond.get("denied_targets", []):
                deny_matches.append(pol)
                continue
            if requested_profile and requested_profile in cond.get("denied_profiles", []):
                deny_matches.append(pol)

        if deny_matches:
            return PolicyDecision(
                decision="deny",
                reason="EXPLICIT_POLICY_DENY",
                matched_policy_ids=[str(p.id) for p in deny_matches],
                effective_policy_version=max(p.version for p in deny_matches),
                fail_closed=True,
            )

        # 2. Required PQC fails closed when recipient incompatible or profile downgraded
        for pol in unexpired:
            cond = pol.conditions
            req_profile = cond.get("required_profile")
            allow_legacy = bool(cond.get("allow_legacy_fallback", False))
            if req_profile == "HYBRID_PQC_V1":
                if not recipient_compatible:
                    if allow_legacy and requested_profile == "CLASSICAL_LEGACY":
                        continue
                    return PolicyDecision(
                        decision="hold",
                        reason="REQUIRED_PQC_INCOMPATIBLE_RECIPIENT",
                        matched_policy_ids=[str(pol.id)],
                        effective_policy_version=pol.version,
                        fail_closed=True,
                    )
                if requested_profile is not None and requested_profile != "HYBRID_PQC_V1":
                    if allow_legacy and requested_profile == "CLASSICAL_LEGACY":
                        continue
                    return PolicyDecision(
                        decision="hold",
                        reason="REQUIRED_PQC_PROFILE_MISMATCH",
                        matched_policy_ids=[str(pol.id)],
                        effective_policy_version=pol.version,
                        fail_closed=True,
                    )

        # 3. Target/action allowlist enforcement if specified on top policy
        primary = unexpired[0]
        allowed_actions = primary.conditions.get("allowed_actions")
        if action_type and isinstance(allowed_actions, list) and action_type not in allowed_actions:
            return PolicyDecision(
                decision="deny",
                reason="ACTION_NOT_IN_ALLOWLIST",
                matched_policy_ids=[str(primary.id)],
                effective_policy_version=primary.version,
                fail_closed=True,
            )

        return PolicyDecision(
            decision="allow",
            reason="POLICY_ALLOW",
            matched_policy_ids=matched_ids,
            effective_policy_version=top_version,
            fail_closed=False,
        )

    def build_signed_endpoint_snapshot(
        self,
        db: Session,
        *,
        tenant_id: UUID,
    ) -> dict[str, Any]:
        """Serialize all active policies for tenant and sign with HMAC-SHA256."""
        active_rows = (
            db.query(SecurityPolicy)
            .filter(
                SecurityPolicy.tenant_id == tenant_id,
                SecurityPolicy.status == "active",
            )
            .order_by(SecurityPolicy.subject.asc(), SecurityPolicy.version.desc())
            .all()
        )
        now = datetime.now(timezone.utc)
        policy_version = max((p.version for p in active_rows), default=0)
        serialized = [
            {
                "id": str(p.id),
                "name": p.name,
                "subject": p.subject,
                "version": p.version,
                "conditions": p.conditions,
                "status": p.status,
            }
            for p in active_rows
        ]
        canonical_payload = json.dumps(
            {
                "tenant_id": str(tenant_id),
                "policy_version": policy_version,
                "issued_at": now.isoformat(),
                "policies": serialized,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        secret = get_settings().auth_secret_key.encode("utf-8")
        signature = hmac.new(secret, canonical_payload, hashlib.sha256).hexdigest()
        return {
            "policy_version": policy_version,
            "issued_at": now,
            "signature": signature,
            "policies": serialized,
        }
