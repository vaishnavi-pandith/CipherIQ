from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi import BackgroundTasks
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.routes.verification import get_verification, trigger_verification
from app.auth.rbac import TENANT_A_ID, TENANT_B_ID, AuthContext
from app.core.errors import AppError
from app.models.tables import (
    ActionExecution,
    Approval,
    Base,
    Finding,
    Job,
    RemediationPlan,
)
from app.schemas.verification import VerificationCreateRequest
from app.verification.service import verify_job


def test_missing_evidence_idempotency_and_tenant_isolation():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    db = factory()
    now = datetime.now(timezone.utc)
    finding = Finding(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        rule_id="KEX_CLASSICAL",
        rule_version="1",
        category="transport",
        severity="high",
        status="open",
        confidence=1,
        visibility="verified",
        evidence_ids=[],
        recommendation_ids=[],
        details={},
        observed_at=now,
    )
    plan = RemediationPlan(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        target_asset_ids=[],
        finding_ids=[str(finding.id)],
        actions=[{"action_type": "enable_hybrid_pqc"}],
        policy_version=1,
        plan_hash="a" * 64,
        status="executed",
        expires_at=now + timedelta(hours=1),
    )
    approval = Approval(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        plan_id=plan.id,
        plan_hash=plan.plan_hash,
        actor_id="approver",
        decision="approved",
        reason="lab",
        expires_at=plan.expires_at,
        created_at=now - timedelta(seconds=20),
    )
    action = ActionExecution(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key="execute",
        status="completed",
        receipt={"success": True, "verified": True},
    )
    db.add_all([finding, plan, approval, action])
    db.commit()
    auth = AuthContext(
        tenant_id=TENANT_A_ID, actor_id="operator", role="operator", request_id="test"
    )
    foreign = AuthContext(
        tenant_id=TENANT_B_ID, actor_id="operator", role="operator", request_id="test"
    )
    body = VerificationCreateRequest(action_id=action.id)

    def start(context):
        return trigger_verification(
            body, BackgroundTasks(), "verify-one", context, db, factory
        )

    response = start(auth)
    verify_job(db, tenant_id=TENANT_A_ID, job_id=response.job_id, correlation_id="test")
    job = db.get(Job, response.job_id)
    assert job.status == "completed"
    result = get_verification(job.resource_id, auth, db)
    assert result.verdict == "unknown"
    assert result.after_state["message_protection"]["status"] == "unknown"
    assert result.after_state["transport"]["status"] == "unknown"
    assert db.get(Finding, finding.id).status == "open"
    assert start(auth).job_id == response.job_id
    for key in ("retry-1", "retry-2"):
        trigger_verification(body, BackgroundTasks(), key, auth, db, factory)
    with pytest.raises(AppError) as limit:
        trigger_verification(body, BackgroundTasks(), "retry-3", auth, db, factory)
    assert limit.value.code == "VERIFICATION_RETRY_LIMIT"
    with pytest.raises(AppError) as exc:
        get_verification(job.resource_id, foreign, db)
    assert exc.value.status_code == 404
    with pytest.raises(AppError) as exc:
        start(foreign)
    assert exc.value.status_code == 404
    db.close()
    engine.dispose()


def test_signed_receipts_verify_and_reject_forgery(monkeypatch):
    import json

    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.core.config import get_settings
    from app.models.tables import Asset, AuditLog, SecurityPolicy, VerificationResult
    from app.policies.remediation import compute_plan_hash
    from app.verification.receipts import ingest_receipt

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    db = factory()
    now = datetime.now(timezone.utc)
    actions = [{"action_type": "enable_hybrid_pqc"}]
    target_id = str(uuid4())
    asset = Asset(
        id=UUID(target_id),
        tenant_id=TENANT_A_ID,
        kind="mail_server",
        hostname="synthetic.lab",
        criticality="high",
        confidentiality_years=1,
        extra_metadata={},
    )
    plan_hash = compute_plan_hash(
        tenant_id=TENANT_A_ID,
        target_asset_ids=[target_id],
        finding_ids=[],
        actions=actions,
        policy_version=1,
    )
    plan = RemediationPlan(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        target_asset_ids=[target_id],
        finding_ids=[],
        actions=actions,
        policy_version=1,
        plan_hash=plan_hash,
        status="executed",
        expires_at=now + timedelta(hours=1),
    )
    approval = Approval(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        plan_id=plan.id,
        plan_hash=plan_hash,
        actor_id="approver",
        decision="approved",
        reason="lab",
        expires_at=plan.expires_at,
        created_at=now - timedelta(seconds=20),
    )
    action = ActionExecution(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key="execute",
        status="completed",
        receipt={},
        created_at=now - timedelta(seconds=10),
    )
    baseline = VerificationResult(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        action_id=action.id,
        verifier_actor="baseline-snapshot",
        verdict="pending",
        before_state={
            "captured_at": (now - timedelta(seconds=20)).isoformat(),
            "plan_hash": plan_hash,
            "target_asset_ids": [target_id],
        },
        after_state={},
        evidence_ids=[],
    )
    policy = SecurityPolicy(
        id=uuid4(),
        tenant_id=TENANT_A_ID,
        name="lab",
        subject="mail.outbound",
        version=1,
        status="active",
        conditions={
            "required_profile": "HYBRID_PQC_V1",
            "allow_legacy_fallback": False,
        },
    )
    audit = AuditLog(
        tenant_id=TENANT_A_ID,
        actor_id="executor",
        action="remediation.executed",
        resource=f"plan:{plan.id}",
        outcome="success",
        correlation_id="test",
        details={"execution_id": str(action.id)},
    )
    db.add_all([asset, plan, approval, action, baseline, policy, audit])
    db.commit()
    private = {
        role: Ed25519PrivateKey.generate()
        for role in ("sender", "recipient", "observer")
    }
    anchors = {
        role: {
            "tenant_id": str(TENANT_A_ID),
            "kind": role,
            "target_asset_ids": [target_id],
            "public_key": key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode(),
        }
        for role, key in private.items()
    }
    monkeypatch.setattr(
        get_settings(), "verification_receipt_public_keys", json.dumps(anchors)
    )
    for role, key in private.items():
        auth = AuthContext(TENANT_A_ID, role, "endpoint", "test")
        payload = {
            "iss": role,
            "sub": role,
            "aud": "cipheriq-verification",
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + 300,
            "jti": f"{role}-receipt-123",
            "tenant_id": str(TENANT_A_ID),
            "action_id": str(action.id),
            "target_asset_id": target_id,
            "kind": role,
            "message_id": "synthetic-test",
            "payload_sha256": "a" * 64,
            "profile": "HYBRID_PQC_V1",
            "policy_version": 1,
            "synthetic": True,
            "outcome": {
                "sender": "protected",
                "recipient": "verified",
                "observer": "lab_checks_passed",
            }[role],
        }
        if role == "recipient":
            payload["recipient_capable"] = True
        if role == "observer":
            payload.update(
                tamper_rejected=True,
                wrong_key_rejected=True,
                relay_ciphertext_only=True,
            )
        token = jwt.encode(payload, key, algorithm="EdDSA")
        with pytest.raises(AppError):
            ingest_receipt(
                db,
                token=jwt.encode(
                    payload, Ed25519PrivateKey.generate(), algorithm="EdDSA"
                ),
                auth=auth,
            )
        with pytest.raises(AppError):
            ingest_receipt(
                db,
                token=jwt.encode(
                    {**payload, "target_asset_id": str(uuid4())}, key, algorithm="EdDSA"
                ),
                auth=auth,
            )
        with pytest.raises(AppError):
            ingest_receipt(
                db,
                token=jwt.encode(
                    {**payload, "exp": int(now.timestamp()) - 1}, key, algorithm="EdDSA"
                ),
                auth=auth,
            )
        with pytest.raises(AppError):
            ingest_receipt(
                db, token=token, auth=AuthContext(TENANT_B_ID, role, "endpoint", "test")
            )
        ingest_receipt(db, token=token, auth=auth)
        ingest_receipt(db, token=token, auth=auth)
        with pytest.raises(AppError):
            ingest_receipt(
                db,
                token=jwt.encode(
                    {**payload, "message_id": "changed"}, key, algorithm="EdDSA"
                ),
                auth=auth,
            )
    auth = AuthContext(TENANT_A_ID, "operator", "operator", "test")
    response = trigger_verification(
        VerificationCreateRequest(action_id=action.id),
        BackgroundTasks(),
        "positive",
        auth,
        db,
        factory,
    )
    verify_job(db, tenant_id=TENANT_A_ID, job_id=response.job_id, correlation_id="test")
    result = get_verification(db.get(Job, response.job_id).resource_id, auth, db)
    assert result.verdict == "verified"
    assert result.after_state["message_protection"]["status"] == "verified"
    assert result.after_state["transport"]["status"] == "unknown"
    assert len(result.evidence_ids) == 3
    db.close()
    engine.dispose()
