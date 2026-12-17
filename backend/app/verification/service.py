"""Verify from independently stored observations, never the executor's success claim."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.models.tables import (
    ActionExecution,
    AgentEvent,
    AgentRun,
    Approval,
    Asset,
    AuditLog,
    Capture,
    Finding,
    Job,
    NetworkSession,
    RemediationPlan,
    SecurityPolicy,
    VerificationResult,
)
from app.outbox import emit_outbox_event
from app.policies.remediation import compute_plan_hash
from app.tls_audit.iana_registry import lookup_named_group
from app.verification.receipts import collect_receipts


def _utc(value: datetime) -> datetime:
    return (
        value.replace(tzinfo=timezone.utc)
        if value.tzinfo is None
        else value.astimezone(timezone.utc)
    )


def verify_job(
    db: Session, *, tenant_id: UUID, job_id: UUID, correlation_id: str
) -> None:
    job = (
        db.query(Job)
        .filter_by(id=job_id, tenant_id=tenant_id, kind="verification")
        .first()
    )
    if job is None or job.status != "queued":
        return
    result = (
        db.query(VerificationResult)
        .filter_by(id=job.resource_id, tenant_id=tenant_id)
        .one()
    )
    action = (
        db.query(ActionExecution)
        .filter_by(id=result.action_id, tenant_id=tenant_id)
        .one()
    )
    plan = (
        db.query(RemediationPlan)
        .filter_by(id=action.plan_id, tenant_id=tenant_id)
        .one()
    )
    baseline = (
        db.query(VerificationResult)
        .filter_by(
            tenant_id=tenant_id, action_id=action.id, verifier_actor="baseline-snapshot"
        )
        .order_by(VerificationResult.created_at.asc())
        .first()
    )
    before = (
        dict(baseline.before_state)
        if baseline
        else {"unknown": "No pre-action snapshot exists"}
    )
    target_ids = [UUID(value) for value in plan.target_asset_ids]
    findings = (
        db.query(Finding)
        .filter(
            Finding.tenant_id == tenant_id,
            Finding.id.in_([UUID(value) for value in plan.finding_ids]),
        )
        .all()
    )
    observations = (
        db.query(NetworkSession, Capture)
        .join(Capture, NetworkSession.capture_id == Capture.id)
        .filter(
            NetworkSession.tenant_id == tenant_id,
            Capture.tenant_id == tenant_id,
            NetworkSession.asset_id.in_(target_ids),
            Capture.status == "parsed",
        )
        .order_by(NetworkSession.observed_at.desc())
        .limit(100)
        .all()
    )
    # A capture uploaded later may contain old traffic. Both timestamps must be post-action.
    fresh = [
        (s, c)
        for s, c in observations
        if _utc(s.observed_at) > _utc(action.created_at)
        and _utc(c.created_at) > _utc(action.created_at)
    ]
    transport = {
        "status": "unknown",
        "reason": "No fresh comparable transport observation",
        "evidence_ids": [],
    }
    if fresh:
        s, c = fresh[0]
        fields = s.tls_fields or {}
        group_code = fields.get("negotiated_group_code")
        group = lookup_named_group(group_code) if isinstance(group_code, int) else None
        classical = bool(fields.get("tls_observed") and group and group.classical_only)
        transport = {
            "status": "failed" if classical else "unknown",
            "reason": (
                "Fresh session negotiated a classical-only group"
                if classical
                else "Fresh observation does not establish quantum-resistant transport"
            ),
            "session_id": str(s.id),
            "capture_id": str(c.id),
            "sha256": c.sha256,
            "observed_at": s.observed_at.isoformat(),
            "tls_version": fields.get("tls_version"),
            "negotiated_group": fields.get("negotiated_group"),
            "evidence_ids": [f"capture:{c.id}:sha256:{c.sha256}"],
        }
    open_findings = [
        {"id": str(f.id), "rule_id": f.rule_id, "status": f.status} for f in findings
    ]
    message = {
        "status": "unknown",
        "reason": "Trusted sender and recipient receipts and synthetic payload proof are unavailable",
    }
    action_types = [str(a.get("action_type", "")) for a in plan.actions]
    unsupported = [a for a in action_types if a != "enable_hybrid_pqc"]
    receipts = collect_receipts(db, tenant_id=tenant_id, action=action)
    by_kind = {r.kind: r for r in receipts}
    approval = (
        db.query(Approval)
        .filter_by(id=action.approval_id, tenant_id=tenant_id, plan_id=plan.id)
        .first()
    )
    computed_hash = compute_plan_hash(
        tenant_id=tenant_id,
        target_asset_ids=plan.target_asset_ids,
        finding_ids=plan.finding_ids,
        actions=plan.actions,
        policy_version=plan.policy_version,
    )
    authorized_plan = bool(
        approval
        and approval.decision == "approved"
        and approval.plan_hash == plan.plan_hash == computed_hash
        and _utc(approval.created_at) <= _utc(action.created_at)
        and _utc(action.created_at) < _utc(approval.expires_at)
        and _utc(action.created_at) < _utc(plan.expires_at)
    )
    try:
        baseline_time = _utc(datetime.fromisoformat(str(before.get("captured_at", ""))))
        baseline_valid = bool(
            baseline_time <= _utc(action.created_at)
            and before.get("plan_hash") == plan.plan_hash
            and before.get("target_asset_ids") == plan.target_asset_ids
        )
    except ValueError:
        baseline_valid = False
    execution_audit = (
        db.query(AuditLog)
        .filter_by(
            tenant_id=tenant_id,
            action="remediation.executed",
            resource=f"plan:{plan.id}",
        )
        .all()
    )
    executor_ids = {
        row.actor_id
        for row in execution_audit
        if row.details.get("execution_id") == str(action.id)
    }
    if (
        set(by_kind) == {"sender", "recipient", "observer"}
        and authorized_plan
        and baseline_valid
        and not unsupported
    ):
        sender, recipient, observer = (
            by_kind[k] for k in ("sender", "recipient", "observer")
        )
        identities = {sender.sub, recipient.sub, observer.sub}
        agreement = (
            len(
                {
                    (
                        r.target_asset_id,
                        r.message_id,
                        r.payload_sha256,
                        r.profile,
                        r.policy_version,
                    )
                    for r in by_kind.values()
                }
            )
            == 1
        )
        active_policy = (
            db.query(SecurityPolicy)
            .filter_by(
                tenant_id=tenant_id,
                subject="mail.outbound",
                status="active",
                version=sender.policy_version,
            )
            .all()
        )
        policy_ok = any(
            (p.conditions or {}).get("required_profile") == "HYBRID_PQC_V1"
            and (p.conditions or {}).get("allow_legacy_fallback") is False
            for p in active_policy
        )
        checks_ok = (
            len(plan.target_asset_ids) == 1
            and str(sender.target_asset_id) in plan.target_asset_ids
            and db.query(Asset.id)
            .filter_by(tenant_id=tenant_id, id=sender.target_asset_id)
            .first()
            is not None
            and recipient.recipient_capable is True
            and observer.tamper_rejected is True
            and observer.wrong_key_rejected is True
            and observer.relay_ciphertext_only is True
        )
        if (
            len(identities) == 3
            and len(executor_ids) == 1
            and not identities.intersection(executor_ids)
            and agreement
            and policy_ok
            and checks_ok
            and action_types
        ):
            message = {
                "status": "verified",
                "reason": "Trusted lab receipts agree on synthetic message and independent checks",
                "message_id": sender.message_id,
                "policy_version": sender.policy_version,
                "evidence_ids": [
                    f"verification-receipt:{r.jti}" for r in by_kind.values()
                ],
            }
    result.before_state = before
    result.after_state = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "message_protection": message,
        "transport": transport,
        "findings": open_findings,
        "unsupported_actions": unsupported,
        "reason": (
            "Endpoint action verified; transport remains independently assessed"
            if message["status"] == "verified"
            else "Independent verification evidence is incomplete"
        ),
        "retry_policy": "Manual retry when new evidence is available; no action is repeated",
    }
    result.evidence_ids = transport["evidence_ids"] + message.get("evidence_ids", [])
    result.verdict = message["status"]
    result.verifier_actor = "verification-service"
    job.status, job.progress, job.attempts = "completed", 100, 1
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            actor_id="verification-service",
            action="verification.completed",
            resource=f"verification:{result.id}",
            outcome=result.verdict,
            correlation_id=correlation_id,
            details={"action_id": str(action.id)},
        )
    )
    emit_outbox_event(
        db,
        tenant_id=tenant_id,
        event_type="verification.completed",
        aggregate_id=result.id,
        revision=1,
        actor_id="verification-service",
        correlation_id=correlation_id,
        payload={
            "verification_id": str(result.id),
            "action_id": str(action.id),
            "verdict": result.verdict,
        },
    )
    if plan.run_id:
        run = db.query(AgentRun).filter_by(id=plan.run_id, tenant_id=tenant_id).first()
        retrying_this_action = bool(
            run is not None
            and run.status == "escalated"
            and (run.budget or {}).get("verification_action_id") == str(action.id)
        )
        if run is not None and (run.status == "verifying" or retrying_this_action):
            last = (
                db.query(AgentEvent.seq)
                .filter_by(run_id=run.id, tenant_id=tenant_id)
                .order_by(AgentEvent.seq.desc())
                .first()
            )
            run.stage, run.status = (
                ("Completed", "completed")
                if result.verdict == "verified"
                else ("Escalated", "escalated")
            )
            run.budget = {
                **dict(run.budget or {}),
                "verification_action_id": str(action.id),
            }
            db.add(
                AgentEvent(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    run_id=run.id,
                    seq=(last[0] + 1 if last else 1),
                    agent_name="Verification",
                    event_type="verification.completed",
                    status=result.verdict,
                    tool_name=None,
                    redacted_details={
                        "verification_id": str(result.id),
                        "reason": result.after_state["reason"],
                    },
                )
            )
    db.commit()
