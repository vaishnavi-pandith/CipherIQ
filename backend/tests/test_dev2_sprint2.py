"""Dev 2 Sprint 2 tests: 6-agent orchestration, tool gateway, approval gate, and WS stream."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.websockets import WebSocketDisconnect

from app.agents.tools import AgentToolGateway, ToolContext, redact_value
from app.auth.rbac import TENANT_A_ID, TENANT_B_ID
from app.core.database import get_db, get_session_factory
from app.core.errors import AppError
from app.main import app
from app.models.tables import Approval, Asset, Base, Finding, SecurityPolicy

LAB_SCOPE_ID = UUID("5c0be000-0000-4000-8000-000000000001")


@pytest.fixture()
def isolated_db():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def _override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_session_factory] = lambda: TestingSession
    try:
        yield TestingSession
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _token(client: TestClient, tenant_slug: str, role: str) -> str:
    resp = client.post("/api/v1/auth/dev-token", json={"tenant_slug": tenant_slug, "role": role})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def _seed_asset_and_finding(SessionLocal) -> tuple[UUID, UUID]:
    db = SessionLocal()
    try:
        asset = Asset(
            id=uuid4(),
            tenant_id=TENANT_A_ID,
            kind="mail_server",
            hostname="mx1.lab.cipheriq.test",
            criticality="high",
            confidentiality_years=10,
            extra_metadata={},
        )
        db.add(asset)
        db.flush()
        finding = Finding(
            id=uuid4(),
            tenant_id=TENANT_A_ID,
            asset_id=asset.id,
            session_id=None,
            rule_id="KEX_CLASSICAL",
            rule_version="1.0.0",
            category="quantum_exposure",
            severity="medium",
            status="open",
            confidence=1.0,
            visibility="verified",
            evidence_ids=["capture:demo:sha256:abc123"],
            recommendation_ids=["REC-ENABLE-HYBRID-PQC"],
            details={"negotiated_group": "x25519"},
            observed_at=datetime.now(timezone.utc),
        )
        db.add(finding)
        db.commit()
        return asset.id, finding.id
    finally:
        db.close()


def test_six_agent_run_and_approval_execution_lifecycle(isolated_db) -> None:
    asset_id, _finding_id = _seed_asset_and_finding(isolated_db)
    client = TestClient(app)

    analyst_tok = _token(client, "tenant-a", "analyst")
    approver_tok = _token(client, "tenant-a", "approver")
    operator_tok = _token(client, "tenant-a", "operator")

    # 1. Start 6-agent run
    start = client.post(
        "/api/v1/agents/runs",
        headers={"Authorization": f"Bearer {analyst_tok}", "Idempotency-Key": "run-1"},
        json={
            "objective": "Assess classical KEX exposure and propose HYBRID_PQC_V1 remediation",
            "target_asset_ids": [str(asset_id)],
            "scope_id": str(LAB_SCOPE_ID),
        },
    )
    assert start.status_code == 202
    run_id = start.json()["run_id"]

    # 2. Verify all 6 roles emitted monotonically ordered events and paused at AwaitingApproval
    detail = client.get(
        f"/api/v1/agents/runs/{run_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert detail.status_code == 200
    body = detail.json()
    assert body["stage"] == "AwaitingApproval"
    assert body["status"] == "awaiting_approval"
    assert len(body["plan_ids"]) == 1
    plan_id = body["plan_ids"][0]

    events = client.get(
        f"/api/v1/agents/runs/{run_id}/events?since_seq=0",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert events.status_code == 200
    ev_items = events.json()["items"]
    seqs = [e["seq"] for e in ev_items]
    assert seqs == sorted(seqs) and len(seqs) >= 10
    agents_seen = {e["agent_name"] for e in ev_items}
    assert {
        "Reconnaissance",
        "Threat Intelligence",
        "Risk Intelligence",
        "Compliance",
        "Remediation",
        "Verification",
    }.issubset(agents_seen)

    # Replay from mid-sequence returns only newer events
    tail = client.get(
        f"/api/v1/agents/runs/{run_id}/events?since_seq={seqs[4]}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert all(e["seq"] > seqs[4] for e in tail.json()["items"])

    # 3. Inspect proposed plan & pending approval
    plan_resp = client.get(
        f"/api/v1/remediation/plans/{plan_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
    )
    assert plan_resp.status_code == 200
    plan_hash = plan_resp.json()["plan_hash"]
    assert plan_resp.json()["status"] == "awaiting_approval"

    db = isolated_db()
    approval_id = db.query(Approval.id).filter_by(plan_id=UUID(plan_id)).scalar()
    db.close()

    # 4. Mismatched plan_hash must fail closed (409)
    bad_hash = client.post(
        f"/api/v1/approvals/{approval_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "plan_hash": "0" * 64, "reason": "wrong hash"},
    )
    assert bad_hash.status_code == 409
    assert bad_hash.json()["error"]["code"] == "PLAN_HASH_MISMATCH"

    # 5. Valid non-self approval succeeds
    approve = client.post(
        f"/api/v1/approvals/{approval_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "plan_hash": plan_hash, "reason": "Approved for Sprint 2"},
    )
    assert approve.status_code == 200
    assert approve.json()["decision"] == "approved"

    # 6. Execute approved plan idempotently
    exec_resp = client.post(
        f"/api/v1/remediation/plans/{plan_id}/execute",
        headers={"Authorization": f"Bearer {operator_tok}", "Idempotency-Key": "exec-1"},
        json={"plan_hash": plan_hash, "approval_id": str(approval_id)},
    )
    assert exec_resp.status_code == 202

    exec_dup = client.post(
        f"/api/v1/remediation/plans/{plan_id}/execute",
        headers={"Authorization": f"Bearer {operator_tok}", "Idempotency-Key": "exec-1"},
        json={"plan_hash": plan_hash, "approval_id": str(approval_id)},
    )
    assert exec_dup.status_code == 202

    db = isolated_db()
    active_policies = (
        db.query(SecurityPolicy)
        .filter_by(tenant_id=TENANT_A_ID, status="active", subject="mail.outbound")
        .all()
    )
    db.close()
    assert len(active_policies) == 1
    assert active_policies[0].conditions["required_profile"] == "HYBRID_PQC_V1"


def test_denial_self_approval_and_expired_approval_fail_closed(isolated_db) -> None:
    asset_id, finding_id = _seed_asset_and_finding(isolated_db)
    client = TestClient(app)
    analyst_tok = _token(client, "tenant-a", "analyst")
    approver_tok = _token(client, "tenant-a", "approver")

    # Propose a plan directly
    create = client.post(
        "/api/v1/remediation/plans",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"finding_ids": [str(finding_id)], "target_asset_ids": [str(asset_id)]},
    )
    assert create.status_code == 202
    plan_id = create.json()["status_url"].rsplit("/", 1)[-1]
    plan_hash = client.get(
        f"/api/v1/remediation/plans/{plan_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
    ).json()["plan_hash"]

    db = isolated_db()
    approval_id = db.query(Approval.id).filter_by(plan_id=UUID(plan_id)).scalar()
    db.close()

    # Denial leaves zero active policies
    deny = client.post(
        f"/api/v1/approvals/{approval_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "denied", "plan_hash": plan_hash, "reason": "Hold off on rollout"},
    )
    assert deny.status_code == 200
    assert deny.json()["decision"] == "denied"

    db = isolated_db()
    assert db.query(SecurityPolicy).filter_by(tenant_id=TENANT_A_ID, status="active").count() == 0

    # Expired approval must reject
    expired_plan_resp = client.post(
        "/api/v1/remediation/plans",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"finding_ids": [str(finding_id)], "target_asset_ids": [str(asset_id)]},
    )
    exp_plan_id = expired_plan_resp.json()["status_url"].rsplit("/", 1)[-1]
    exp_approval = db.query(Approval).filter_by(plan_id=UUID(exp_plan_id)).first()
    exp_approval.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db.commit()
    exp_hash = exp_approval.plan_hash
    exp_id = exp_approval.id
    db.close()

    exp_resp = client.post(
        f"/api/v1/approvals/{exp_id}",
        headers={"Authorization": f"Bearer {approver_tok}"},
        json={"decision": "approved", "plan_hash": exp_hash, "reason": "Too late"},
    )
    assert exp_resp.status_code == 409
    assert exp_resp.json()["error"]["code"] == "APPROVAL_EXPIRED"


def test_tool_gateway_budget_allowlist_and_redaction(isolated_db) -> None:
    gateway = AgentToolGateway()
    ctx = ToolContext(
        tenant_id=TENANT_A_ID,
        actor_id="analyst@tenant-a",
        scope_id=LAB_SCOPE_ID,
        run_id=uuid4(),
        correlation_id="corr-1",
        max_tool_calls=1,
    )
    with pytest.raises(AppError) as err:
        gateway._consume_budget(ctx, "exec_shell")
    assert err.value.code == "TOOL_NOT_ALLOWLISTED"

    db = isolated_db()
    gateway.check_keys_and_policies(db, ctx)
    with pytest.raises(AppError) as budget_err:
        gateway.check_keys_and_policies(db, ctx)
    assert budget_err.value.code == "AGENT_BUDGET_EXCEEDED"
    db.close()

    redacted = redact_value({"private_key": "SECRET", "safe": "ok", "token": "abc"})
    assert redacted["private_key"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert redacted["safe"] == "ok"


def test_websocket_tenant_isolation_and_cancel(isolated_db) -> None:
    asset_id, _ = _seed_asset_and_finding(isolated_db)
    client = TestClient(app)
    tok_a = _token(client, "tenant-a", "analyst")
    tok_b = _token(client, "tenant-b", "analyst")

    start = client.post(
        "/api/v1/agents/runs",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "objective": "Verify WS tenant isolation",
            "target_asset_ids": [str(asset_id)],
            "scope_id": str(LAB_SCOPE_ID),
        },
    )
    run_id = start.json()["run_id"]

    # Tenant B cannot connect to Tenant A's run WebSocket
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/agents/{run_id}?token={tok_b}"):
            pass

    # Tenant A connects and receives ws.connected
    with client.websocket_connect(f"/ws/agents/{run_id}?token={tok_a}") as ws:
        msg = ws.receive_json()
        assert msg["event_type"] == "ws.connected"
        assert msg["run_id"] == run_id

    # Cancel run
    cancel = client.post(
        f"/api/v1/agents/runs/{run_id}/cancel",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"reason": "Operator cancelled"},
    )
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"
