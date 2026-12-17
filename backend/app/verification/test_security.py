"""Focused in-process security regressions independent of the HTTP test client."""

from uuid import uuid4

import pytest

from app.auth.rbac import TENANT_A_ID, TENANT_B_ID
from app.core.errors import AppError
from app.knowledge.retrieval import HybridGraphRAGService
from app.knowledge.store import InMemoryGraphStore, tenant_node_key


def test_graph_tenant_isolation_and_injection_denial():
    store = InMemoryGraphStore()
    asset_id = str(uuid4())
    key = tenant_node_key(str(TENANT_A_ID), "Asset", asset_id)
    store.upsert_node(
        label="Asset",
        key_field="node_key",
        key_value=key,
        properties={"node_key": key, "id": asset_id, "tenant_id": str(TENANT_A_ID)},
    )
    service = HybridGraphRAGService(store)
    result_a = service.run_template_query(
        tenant_id=TENANT_A_ID,
        template_id="asset_exposure_paths",
        params={"asset_id": asset_id},
    )
    result_b = service.run_template_query(
        tenant_id=TENANT_B_ID,
        template_id="asset_exposure_paths",
        params={"asset_id": asset_id},
    )
    assert result_a["nodes"]
    assert not result_b["nodes"]
    with pytest.raises(AppError):
        service.run_template_query(
            tenant_id=TENANT_B_ID,
            template_id="asset_exposure_paths",
            params={"asset_id": asset_id, "tenant_id": str(TENANT_A_ID)},
        )
    with pytest.raises(AppError):
        service.run_template_query(
            tenant_id=TENANT_A_ID,
            template_id="asset_exposure_paths",
            params={"asset_id": "x; DETACH DELETE n"},
        )


def test_changed_plan_stale_approval_and_reused_execution_key_are_denied():
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.auth.rbac import AuthContext
    from app.models.tables import (
        ActionExecution,
        Approval,
        Base,
        RemediationPlan,
        SecurityPolicy,
    )
    from app.policies.remediation import RemediationGateway, compute_plan_hash
    from app.schemas.policy import PlanExecuteRequest

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    actions = [{"action_type": "enable_hybrid_pqc"}]
    digest = compute_plan_hash(
        tenant_id=TENANT_A_ID,
        target_asset_ids=[],
        finding_ids=[],
        actions=actions,
        policy_version=1,
    )
    with Session(engine, autoflush=False, expire_on_commit=False) as db:
        plan = RemediationPlan(
            id=uuid4(),
            tenant_id=TENANT_A_ID,
            target_asset_ids=[],
            finding_ids=[],
            actions=actions,
            policy_version=1,
            plan_hash=digest,
            status="approved",
            expires_at=now + timedelta(hours=1),
        )
        approval = Approval(
            id=uuid4(),
            tenant_id=TENANT_A_ID,
            plan_id=plan.id,
            plan_hash=digest,
            actor_id="approver",
            decision="approved",
            reason="lab",
            expires_at=now - timedelta(seconds=1),
        )
        db.add_all([plan, approval])
        db.commit()
        auth = AuthContext(TENANT_A_ID, "operator", "operator", "test")
        request = PlanExecuteRequest(plan_hash=digest, approval_id=approval.id)
        gateway = RemediationGateway()
        with pytest.raises(AppError) as exc:
            gateway.execute_plan(
                db, auth=auth, plan_id=plan.id, body=request, idempotency_key="first"
            )
        assert exc.value.code == "APPROVAL_EXPIRED"
        plan.actions = [{"action_type": "enforce_min_tls"}]
        db.commit()
        with pytest.raises(AppError) as exc:
            gateway.execute_plan(
                db, auth=auth, plan_id=plan.id, body=request, idempotency_key="first"
            )
        assert exc.value.code == "PLAN_HASH_MISMATCH"
        assert db.query(ActionExecution).count() == 0
        assert db.query(SecurityPolicy).count() == 0
        existing = ActionExecution(
            id=uuid4(),
            tenant_id=TENANT_A_ID,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key="prior",
            status="completed",
            receipt={"plan_hash": digest},
        )
        db.add(existing)
        db.commit()
        with pytest.raises(AppError) as exc:
            gateway.execute_plan(
                db, auth=auth, plan_id=uuid4(), body=request, idempotency_key="prior"
            )
        assert exc.value.code == "IDEMPOTENCY_CONFLICT"
    engine.dispose()


def test_foreign_websocket_run_is_closed_before_accept():
    import asyncio
    from datetime import datetime, timezone
    from unittest.mock import AsyncMock

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.api.routes.ws import stream_agent_run
    from app.auth.jwt import create_access_token
    from app.models.tables import AgentRun, Base

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    run_id = uuid4()
    with factory() as db:
        db.add(
            AgentRun(
                id=run_id,
                tenant_id=TENANT_A_ID,
                scope_id=uuid4(),
                objective="test",
                target_asset_ids=[],
                stage="Investigating",
                status="running",
                budget={},
                revision=1,
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    class Socket:
        def __init__(self):
            self.query_params = {
                "token": create_access_token(
                    subject="b", tenant_id=TENANT_B_ID, role="analyst"
                )
            }
            self.headers = {}
            self.close = AsyncMock()
            self.accept = AsyncMock()

    socket = Socket()
    asyncio.run(stream_agent_run(socket, run_id, factory))
    socket.close.assert_awaited_once_with(code=1008)
    socket.accept.assert_not_awaited()
    engine.dispose()
