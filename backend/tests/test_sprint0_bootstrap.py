"""Sprint 0 bootstrap verification tests."""

from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.auth.rbac import TENANT_A_ID, TENANT_B_ID
from app.core.errors import AppError
from app.core.object_store import LocalObjectStore
from app.main import app
from app.models import Base, OutboxEvent
from app.outbox import emit_outbox_event

client = TestClient(app)


def _issue_token(tenant_slug: str = "tenant-a", role: str = "analyst") -> str:
    resp = client.post(
        "/api/v1/auth/dev-token",
        json={"tenant_slug": tenant_slug, "role": role},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def test_health_live() -> None:
    resp = client.get("/health/live")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"


def test_openapi_has_all_sprint0_routes() -> None:
    schema = app.openapi()
    paths = set(schema["paths"].keys())
    expected = {
        "/health/live",
        "/health/ready",
        "/api/v1/auth/dev-token",
        "/api/v1/captures",
        "/api/v1/captures/{capture_id}",
        "/api/v1/scans",
        "/api/v1/jobs/{job_id}",
        "/api/v1/assets",
        "/api/v1/sessions",
        "/api/v1/sessions/{session_id}",
        "/api/v1/findings",
        "/api/v1/findings/{finding_id}",
        "/api/v1/risk/posture",
        "/api/v1/quantum/readiness",
        "/api/v1/agents/runs",
        "/api/v1/agents/runs/{run_id}",
        "/api/v1/agents/runs/{run_id}/cancel",
        "/api/v1/agents/runs/{run_id}/events",
        "/api/v1/remediation/plans",
        "/api/v1/remediation/plans/{plan_id}",
        "/api/v1/approvals/{approval_id}",
        "/api/v1/remediation/plans/{plan_id}/execute",
        "/api/v1/verification",
        "/api/v1/verification/{verification_id}",
        "/api/v1/identities",
        "/api/v1/keys/{identity}",
        "/api/v1/identities/{identity_id}/rotate",
        "/api/v1/identities/{identity_id}/revoke",
        "/api/v1/policies",
        "/api/v1/policies/{policy_id}/activate",
        "/api/v1/graph/query",
        "/api/v1/knowledge/search",
        "/api/v1/endpoint/telemetry",
        "/api/v1/endpoint/policies",
        "/api/v1/reports",
        "/api/v1/reports/{report_id}",
        "/api/v1/audit",
    }
    missing = expected - paths
    assert not missing, f"Missing routes in OpenAPI: {missing}"


def test_auth_401_and_403_rbac_enforcement() -> None:
    unauth = client.get("/api/v1/findings")
    assert unauth.status_code == 401
    assert unauth.json()["error"]["code"] == "UNAUTHENTICATED"

    analyst_token = _issue_token("tenant-a", "analyst")
    denied = client.post(
        f"/api/v1/approvals/{uuid4()}",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"decision": "approved", "plan_hash": "a" * 64, "reason": "check rbac"},
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "POLICY_DENIED"

    viewer_token = _issue_token("tenant-a", "viewer")
    ok = client.get(
        "/api/v1/risk/posture",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert ok.status_code == 200
    assert ok.json()["overall_status"] == "unknown"


def test_local_object_store_and_tenant_isolation(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path)
    stored = store.put_bytes(
        tenant_id=TENANT_A_ID,
        namespace="captures",
        filename="s01.pcap",
        data=b"synthetic-pcap-bytes",
    )
    assert stored.object_key.startswith(f"{TENANT_A_ID}/")
    assert store.verify_digest(
        tenant_id=TENANT_A_ID,
        object_key=stored.object_key,
        expected_sha256=stored.sha256,
    )
    assert store.get_bytes(tenant_id=TENANT_A_ID, object_key=stored.object_key) == b"synthetic-pcap-bytes"

    try:
        store.get_bytes(tenant_id=TENANT_B_ID, object_key=stored.object_key)
        raise AssertionError("Cross-tenant object read should fail")
    except AppError as exc:
        assert exc.status_code == 403


def test_orm_schema_and_outbox_helper() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    table_names = set(inspect(engine).get_table_names())
    assert len(table_names) == 20

    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as db:
        event = emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="capture.accepted",
            aggregate_id=uuid4(),
            revision=1,
            actor_id="analyst@tenant-a.local",
            correlation_id="req-test-1",
            payload={"filename": "s01.pcap"},
        )
        db.commit()
        persisted = db.query(OutboxEvent).filter_by(event_id=event.event_id).one()
        assert persisted.publish_state == "pending"
        assert persisted.tenant_id == TENANT_A_ID
