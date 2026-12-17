"""Remediation planning, canonical plan-hash approval gate, and restricted executor (Dev 2)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext
from app.core.errors import AppError
from app.models.tables import (
    ActionExecution,
    AgentEvent,
    AgentRun,
    Approval,
    AuditLog,
    Finding,
    RemediationPlan,
    SecurityPolicy,
    VerificationResult,
)
from app.outbox import emit_outbox_event
from app.policies.engine import PolicyEngine
from app.schemas.policy import (
    ApprovalDecisionRequest,
    PlanExecuteRequest,
    PolicyActivateRequest,
    PolicyDraftRequest,
)

ALLOWED_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "enable_hybrid_pqc",
        "enforce_min_tls",
        "enforce_starttls",
        "replace_certificate",
    }
)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_plan_hash(
    *,
    tenant_id: UUID,
    target_asset_ids: list[str],
    finding_ids: list[str],
    actions: list[dict[str, Any]],
    policy_version: int,
) -> str:
    """Compute deterministic SHA-256 over canonical remediation plan fields."""
    canonical = json.dumps(
        {
            "tenant_id": str(tenant_id),
            "target_asset_ids": sorted(target_asset_ids),
            "finding_ids": sorted(finding_ids),
            "actions": actions,
            "policy_version": policy_version,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _derive_actions_from_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Map deterministic findings to allowlisted remediation actions."""
    actions: list[dict[str, Any]] = []
    seen_types: set[str] = set()
    for f in findings:
        if f.rule_id in {"KEX_CLASSICAL", "HYBRID_KEX_MISSING"} and "enable_hybrid_pqc" not in seen_types:
            seen_types.add("enable_hybrid_pqc")
            actions.append(
                {
                    "action_type": "enable_hybrid_pqc",
                    "subject": "mail.outbound",
                    "profile": "HYBRID_PQC_V1",
                    "allow_legacy_fallback": False,
                    "min_tls_version": "1.3",
                }
            )
        elif f.rule_id in {"TLS_DEPRECATED", "TLS_WEAK_CIPHER", "KEX_NO_FS"} and "enforce_min_tls" not in seen_types:
            seen_types.add("enforce_min_tls")
            actions.append(
                {
                    "action_type": "enforce_min_tls",
                    "subject": "mail.transport",
                    "min_tls_version": "1.3",
                }
            )
        elif f.rule_id in {"MAIL_PLAINTEXT", "UPGRADE_MISSING"} and "enforce_starttls" not in seen_types:
            seen_types.add("enforce_starttls")
            actions.append(
                {
                    "action_type": "enforce_starttls",
                    "subject": "mail.transport",
                    "require_starttls": True,
                    "min_tls_version": "1.2",
                }
            )
        elif f.rule_id == "CERT_INVALID" and "replace_certificate" not in seen_types:
            seen_types.add("replace_certificate")
            actions.append(
                {
                    "action_type": "replace_certificate",
                    "subject": "mail.identity",
                    "require_trusted_ca": True,
                }
            )
    if not actions:
        actions.append(
            {
                "action_type": "enable_hybrid_pqc",
                "subject": "mail.outbound",
                "profile": "HYBRID_PQC_V1",
                "allow_legacy_fallback": False,
                "min_tls_version": "1.3",
            }
        )
    return actions


def _next_event_seq(db: Session, run_id: UUID) -> int:
    last = (
        db.query(AgentEvent.seq)
        .filter(AgentEvent.run_id == run_id)
        .order_by(AgentEvent.seq.desc())
        .first()
    )
    return (last[0] + 1) if last else 1


class RemediationGateway:
    """Enforces canonical plan hashes, non-self human approval, and idempotent execution."""

    def __init__(self, policy_service: PolicyEngine | None = None) -> None:
        self._policy_service = policy_service or PolicyEngine()

    def create_plan(
        self,
        db: Session,
        *,
        tenant_id: UUID,
        actor_id: str,
        correlation_id: str,
        finding_ids: list[UUID],
        target_asset_ids: list[UUID],
        actions: list[dict[str, Any]] | None = None,
        run_id: UUID | None = None,
        ttl_minutes: int = 30,
    ) -> tuple[RemediationPlan, Approval]:
        """Create a proposed remediation plan and pending human approval."""
        findings = (
            db.query(Finding)
            .filter(Finding.tenant_id == tenant_id, Finding.id.in_(finding_ids))
            .all()
        )
        if not findings and finding_ids:
            raise AppError(
                status_code=404,
                code="FINDING_NOT_FOUND",
                message="No matching tenant findings found for remediation plan",
            )

        derived_actions = actions if actions is not None else _derive_actions_from_findings(findings)
        for act in derived_actions:
            if act.get("action_type") not in ALLOWED_ACTION_TYPES:
                raise AppError(
                    status_code=422,
                    code="UNSUPPORTED_REMEDIATION_ACTION",
                    message=f"Unsupported remediation action_type '{act.get('action_type')}'",
                )

        active_policies = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.tenant_id == tenant_id, SecurityPolicy.status == "active")
            .all()
        )
        policy_version = max((p.version for p in active_policies), default=1)
        asset_strs = [str(a) for a in target_asset_ids]
        finding_strs = [str(f) for f in finding_ids]

        plan_hash = compute_plan_hash(
            tenant_id=tenant_id,
            target_asset_ids=asset_strs,
            finding_ids=finding_strs,
            actions=derived_actions,
            policy_version=policy_version,
        )
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)

        plan = RemediationPlan(
            id=uuid4(),
            tenant_id=tenant_id,
            run_id=run_id,
            target_asset_ids=asset_strs,
            finding_ids=finding_strs,
            actions=derived_actions,
            policy_version=policy_version,
            plan_hash=plan_hash,
            status="awaiting_approval",
            expires_at=expires_at,
        )
        db.add(plan)
        db.flush()

        approval = Approval(
            id=uuid4(),
            tenant_id=tenant_id,
            plan_id=plan.id,
            plan_hash=plan_hash,
            actor_id="pending",
            decision="pending",
            reason="Awaiting human approval",
            expires_at=expires_at,
        )
        db.add(approval)
        db.flush()

        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="remediation.plan_proposed",
                resource=f"plan:{plan.id}",
                outcome="success",
                correlation_id=correlation_id,
                details={
                    "plan_id": str(plan.id),
                    "approval_id": str(approval.id),
                    "plan_hash": plan_hash,
                    "proposer_actor_id": actor_id,
                },
            )
        )
        emit_outbox_event(
            db,
            tenant_id=tenant_id,
            event_type="approval.requested",
            aggregate_id=approval.id,
            revision=1,
            actor_id=actor_id,
            correlation_id=correlation_id,
            payload={
                "approval_id": str(approval.id),
                "plan_id": str(plan.id),
                "plan_hash": plan_hash,
                "expires_at": expires_at.isoformat(),
            },
        )
        return plan, approval

    def get_plan(self, db: Session, *, tenant_id: UUID, plan_id: UUID) -> RemediationPlan:
        plan = (
            db.query(RemediationPlan)
            .filter(RemediationPlan.tenant_id == tenant_id, RemediationPlan.id == plan_id)
            .first()
        )
        if plan is None:
            raise AppError(
                status_code=404,
                code="PLAN_NOT_FOUND",
                message=f"Remediation plan {plan_id} not found",
            )
        return plan

    def decide_approval(
        self,
        db: Session,
        *,
        auth: AuthContext,
        approval_id: UUID,
        body: ApprovalDecisionRequest,
    ) -> Approval:
        """Approve or deny a pending plan, enforcing exact hash, expiry, and no self-approval."""
        approval = (
            db.query(Approval)
            .filter(Approval.tenant_id == auth.tenant_id, Approval.id == approval_id)
            .first()
        )
        if approval is None:
            approval = (
                db.query(Approval)
                .filter(Approval.tenant_id == auth.tenant_id, Approval.plan_id == approval_id)
                .order_by(Approval.created_at.desc())
                .first()
            )
        if approval is None:
            raise AppError(
                status_code=404,
                code="APPROVAL_NOT_FOUND",
                message=f"Approval {approval_id} not found",
            )

        plan = self.get_plan(db, tenant_id=auth.tenant_id, plan_id=approval.plan_id)

        if approval.decision != "pending":
            raise AppError(
                status_code=409,
                code="APPROVAL_ALREADY_DECIDED",
                message=f"Approval {approval_id} is already '{approval.decision}'",
            )

        now = datetime.now(timezone.utc)
        if _ensure_utc(approval.expires_at) <= now or _ensure_utc(plan.expires_at) <= now:
            approval.decision = "expired"
            plan.status = "expired"
            emit_outbox_event(
                db,
                tenant_id=auth.tenant_id,
                event_type="approval.expired",
                aggregate_id=approval.id,
                revision=2,
                actor_id=auth.actor_id,
                correlation_id=auth.request_id,
                payload={"approval_id": str(approval.id), "plan_id": str(plan.id)},
            )
            db.commit()
            raise AppError(
                status_code=409,
                code="APPROVAL_EXPIRED",
                message="Approval window has expired; generate a fresh remediation plan",
            )

        if body.plan_hash != plan.plan_hash:
            raise AppError(
                status_code=409,
                code="PLAN_HASH_MISMATCH",
                message="Submitted plan_hash does not match the current remediation plan",
            )

        propose_log = (
            db.query(AuditLog)
            .filter(
                AuditLog.tenant_id == auth.tenant_id,
                AuditLog.action == "remediation.plan_proposed",
                AuditLog.resource == f"plan:{plan.id}",
            )
            .order_by(AuditLog.created_at.desc())
            .first()
        )
        if propose_log is not None and propose_log.actor_id == auth.actor_id:
            raise AppError(
                status_code=403,
                code="SELF_APPROVAL_FORBIDDEN",
                message="Plan proposer cannot approve their own remediation plan",
            )

        approval.decision = body.decision
        approval.actor_id = auth.actor_id
        approval.reason = body.reason
        plan.status = "approved" if body.decision == "approved" else "denied"

        if plan.run_id is not None:
            run = (
                db.query(AgentRun)
                .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == plan.run_id)
                .first()
            )
            if run is not None:
                if body.decision == "denied":
                    run.stage = "Cancelled"
                    run.status = "cancelled"
                else:
                    run.stage = "Approved"
                db.add(
                    AgentEvent(
                        id=uuid4(),
                        tenant_id=auth.tenant_id,
                        run_id=run.id,
                        seq=_next_event_seq(db, run.id),
                        agent_name="Supervisor",
                        event_type=f"approval.{body.decision}",
                        tool_name="approval_gate",
                        status=body.decision,
                        redacted_details={
                            "approval_id": str(approval.id),
                            "plan_id": str(plan.id),
                            "plan_hash": plan.plan_hash,
                            "actor_id": auth.actor_id,
                        },
                    )
                )

        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action=f"approval.{body.decision}",
                resource=f"approval:{approval.id}",
                outcome="success",
                correlation_id=auth.request_id,
                details={
                    "approval_id": str(approval.id),
                    "plan_id": str(plan.id),
                    "plan_hash": plan.plan_hash,
                    "reason": body.reason,
                },
            )
        )
        emit_outbox_event(
            db,
            tenant_id=auth.tenant_id,
            event_type="approval.decided",
            aggregate_id=approval.id,
            revision=2,
            actor_id=auth.actor_id,
            correlation_id=auth.request_id,
            payload={
                "approval_id": str(approval.id),
                "plan_id": str(plan.id),
                "decision": body.decision,
                "plan_hash": plan.plan_hash,
            },
        )
        return approval

    def execute_plan(
        self,
        db: Session,
        *,
        auth: AuthContext,
        plan_id: UUID,
        body: PlanExecuteRequest,
        idempotency_key: str,
    ) -> ActionExecution:
        """Revalidate approval and apply allowlisted policy mutations idempotently."""
        existing = (
            db.query(ActionExecution)
            .filter(
                ActionExecution.tenant_id == auth.tenant_id,
                ActionExecution.idempotency_key == idempotency_key,
            )
            .first()
        )
        if existing is not None:
            if (existing.plan_id != plan_id or existing.approval_id != body.approval_id
                    or (existing.receipt or {}).get("plan_hash") != body.plan_hash):
                raise AppError(status_code=409, code="IDEMPOTENCY_CONFLICT",
                               message="Execution idempotency key was used for a different request")
            return existing

        plan = self.get_plan(db, tenant_id=auth.tenant_id, plan_id=plan_id)
        if plan.status != "approved":
            raise AppError(
                status_code=409,
                code="PLAN_NOT_APPROVED",
                message=f"Plan {plan_id} status is '{plan.status}'; must be 'approved' before execution",
            )
        if body.plan_hash != plan.plan_hash:
            raise AppError(
                status_code=409,
                code="PLAN_HASH_MISMATCH",
                message="Execution plan_hash does not match approved plan",
            )
        current_hash = compute_plan_hash(
            tenant_id=auth.tenant_id, target_asset_ids=plan.target_asset_ids,
            finding_ids=plan.finding_ids, actions=plan.actions, policy_version=plan.policy_version,
        )
        if current_hash != plan.plan_hash:
            raise AppError(status_code=409, code="PLAN_HASH_MISMATCH",
                           message="Remediation plan no longer matches its approved hash")

        now = datetime.now(timezone.utc)
        if _ensure_utc(plan.expires_at) <= now:
            plan.status = "expired"
            db.commit()
            raise AppError(
                status_code=409,
                code="PLAN_EXPIRED",
                message="Approved remediation plan has expired",
            )

        approval = (
            db.query(Approval)
            .filter(
                Approval.tenant_id == auth.tenant_id,
                Approval.id == body.approval_id,
                Approval.plan_id == plan.id,
            )
            .first()
        )
        if approval is None or approval.decision != "approved" or approval.plan_hash != plan.plan_hash:
            raise AppError(
                status_code=409,
                code="APPROVAL_INVALID",
                message="Matching approved record not found for plan execution",
            )
        if _ensure_utc(approval.expires_at) <= now:
            raise AppError(
                status_code=409,
                code="APPROVAL_EXPIRED",
                message="Approval has expired before execution",
            )

        before_findings = [
            {"id": str(f.id), "rule_id": f.rule_id, "status": f.status,
             "evidence_ids": f.evidence_ids, "observed_at": f.observed_at.isoformat()}
            for f in db.query(Finding).filter(
                Finding.tenant_id == auth.tenant_id,
                Finding.id.in_([UUID(x) for x in plan.finding_ids]),
            ).all()
        ]
        before_policies = [
            {"id": str(p.id), "name": p.name, "subject": p.subject, "version": p.version, "status": p.status}
            for p in db.query(SecurityPolicy)
            .filter(SecurityPolicy.tenant_id == auth.tenant_id, SecurityPolicy.status == "active")
            .all()
        ]

        applied: list[dict[str, Any]] = []
        for idx, action in enumerate(plan.actions, start=1):
            action_type = action.get("action_type")
            if action_type == "enable_hybrid_pqc":
                draft = self._policy_service.create_draft(
                    db,
                    auth=auth,
                    body=PolicyDraftRequest(
                        name=f"Remediation HYBRID_PQC_V1 ({str(plan.id)[:8]}-{idx})",
                        subject="mail.outbound",
                        conditions={
                            "effect": "allow",
                            "required_profile": "HYBRID_PQC_V1",
                            "allow_legacy_fallback": False,
                            "min_tls_version": "1.3",
                            "approval_mode": "human_required",
                            "precedence": 100,
                        },
                    ),
                )
                activated = self._policy_service.activate_policy(
                    db,
                    auth=auth,
                    policy_id=draft.id,
                    body=PolicyActivateRequest(expected_version=draft.version, approval_id=approval.id),
                )
                applied.append({"action_type": action_type, "policy_id": str(activated.id), "version": activated.version})
            elif action_type in {"enforce_min_tls", "enforce_starttls"}:
                draft = self._policy_service.create_draft(
                    db,
                    auth=auth,
                    body=PolicyDraftRequest(
                        name=f"Remediation Transport Hardening ({str(plan.id)[:8]}-{idx})",
                        subject="mail.transport",
                        conditions={
                            "effect": "allow",
                            "min_tls_version": str(action.get("min_tls_version", "1.3")),
                            "allow_legacy_fallback": False,
                            "approval_mode": "human_required",
                            "precedence": 100,
                        },
                    ),
                )
                activated = self._policy_service.activate_policy(
                    db,
                    auth=auth,
                    policy_id=draft.id,
                    body=PolicyActivateRequest(expected_version=draft.version, approval_id=approval.id),
                )
                applied.append({"action_type": action_type, "policy_id": str(activated.id), "version": activated.version})
            else:
                applied.append({"action_type": action_type, "status": "scheduled_manual_rotation"})

        receipt = {
            "plan_hash": plan.plan_hash,
            "approval_id": str(approval.id),
            "before_policies": before_policies,
            "applied": applied,
            "executed_at": now.isoformat(),
        }
        execution = ActionExecution(
            id=uuid4(),
            tenant_id=auth.tenant_id,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key=idempotency_key,
            status="completed",
            receipt=receipt,
        )
        db.add(execution)
        db.add(VerificationResult(
            id=uuid4(), tenant_id=auth.tenant_id, action_id=execution.id,
            verdict="pending", verifier_actor="baseline-snapshot",
            before_state={"captured_at": now.isoformat(), "findings": before_findings,
                          "policies": before_policies, "target_asset_ids": plan.target_asset_ids,
                          "plan_hash": plan.plan_hash, "policy_version": plan.policy_version},
            after_state={}, evidence_ids=[],
        ))
        plan.status = "executed"

        if plan.run_id is not None:
            run = (
                db.query(AgentRun)
                .filter(AgentRun.tenant_id == auth.tenant_id, AgentRun.id == plan.run_id)
                .first()
            )
            if run is not None:
                run.stage = "Verifying"
                run.status = "verifying"
                db.add(
                    AgentEvent(
                        id=uuid4(),
                        tenant_id=auth.tenant_id,
                        run_id=run.id,
                        seq=_next_event_seq(db, run.id),
                        agent_name="Verification",
                        event_type="action.finished",
                        tool_name="restricted_executor",
                        status="completed",
                        redacted_details={"execution_id": str(execution.id), "applied_count": len(applied)},
                    )
                )

        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action="remediation.executed",
                resource=f"plan:{plan.id}",
                outcome="success",
                correlation_id=auth.request_id,
                details={"execution_id": str(execution.id), "plan_hash": plan.plan_hash},
            )
        )
        emit_outbox_event(
            db,
            tenant_id=auth.tenant_id,
            event_type="action.finished",
            aggregate_id=execution.id,
            revision=1,
            actor_id=auth.actor_id,
            correlation_id=auth.request_id,
            payload={"execution_id": str(execution.id), "plan_id": str(plan.id), "status": "completed"},
        )
        return execution
