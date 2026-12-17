"""Developer 2 Sprint 1 verification tests: GraphRAG, Outbox Projector, Key Directory, Policy Engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.auth.rbac import TENANT_A_ID, TENANT_B_ID
from app.core.config import get_settings
from app.core.database import get_db
from app.graph_projector import GraphProjector
from app.jobs.graph_sync import sync_pending_outbox
from app.knowledge import (
    NEO4J_CONSTRAINTS_AND_INDEXES,
    InMemoryGraphStore,
    seed_knowledge_base,
)
from app.main import app
from app.models import Base, OutboxEvent
from app.outbox import emit_outbox_event
from app.policies import PolicyEngine, compute_bundle_fingerprint, compute_lab_pop
from app.schemas.policy import PolicyActivateRequest, PolicyDraftRequest


@pytest.fixture()
def isolated_env(tmp_path: Path) -> Generator[tuple[TestClient, sessionmaker[Session], InMemoryGraphStore], None, None]:
    db_path = tmp_path / "sprint1_test.db"
    engine = create_engine(
        f"sqlite+pysqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    graph_store = InMemoryGraphStore()
    seed_knowledge_base(graph_store)

    def _override_db() -> Generator[Session, None, None]:
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    from app.knowledge.store import get_graph_store

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_graph_store] = lambda: graph_store

    with TestClient(app) as test_client:
        yield test_client, SessionLocal, graph_store

    app.dependency_overrides.clear()
    engine.dispose()


def _token(client: TestClient, tenant_slug: str, role: str, actor_id: str | None = None) -> str:
    payload: dict[str, str] = {"tenant_slug": tenant_slug, "role": role}
    if actor_id:
        payload["actor_id"] = actor_id
    resp = client.post("/api/v1/auth/dev-token", json=payload)
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


# ---------------------------------------------------------------------------
# 1. Knowledge Base & Ontology (GRAPH-01, GRAPH-02)
# ---------------------------------------------------------------------------


def test_knowledge_base_manifest_ingestion_and_neo4j_ddl() -> None:
    store = InMemoryGraphStore()
    report = seed_knowledge_base(store)

    assert report.documents_ingested == 5
    assert report.chunks_ingested >= 12
    assert report.entities_upserted >= 15
    assert report.relations_upserted >= 15
    assert report.quarantined_items == []

    # Verify Neo4j 5 vector index, full-text indexes, and constraints exist
    ddl_joined = "\n".join(NEO4J_CONSTRAINTS_AND_INDEXES)
    assert "CREATE VECTOR INDEX kb_chunk_embedding" in ddl_joined
    assert "384" in ddl_joined
    assert "CREATE FULLTEXT INDEX kb_chunk_fulltext" in ddl_joined
    assert "CREATE FULLTEXT INDEX kb_entity_fulltext" in ddl_joined
    assert "asset_node_key" in ddl_joined


def test_unreviewed_or_tampered_kb_documents_are_quarantined(tmp_path: Path) -> None:
    kb_dir = tmp_path / "kb"
    (kb_dir / "nist").mkdir(parents=True)
    (kb_dir / "manifests").mkdir(parents=True)

    unreviewed_doc = {
        "doc_id": "UNREVIEWED-DOC",
        "title": "Unreviewed Draft",
        "publisher": "Unknown",
        "edition": "draft",
        "reviewed_status": "pending",
        "sections": [{"section": "S1", "keywords": ["draft"], "text": "Unreviewed content."}],
        "entities": [{"label": "BogusLabel", "canonical_id": "BAD-1"}],
        "relations": [],
    }
    raw = json.dumps(unreviewed_doc).encode("utf-8")
    (kb_dir / "nist" / "draft.json").write_bytes(raw)

    tampered_doc = {
        "doc_id": "TAMPERED-DOC",
        "title": "Tampered",
        "publisher": "NIST",
        "edition": "v1",
        "reviewed_status": "approved",
        "sections": [],
        "entities": [],
        "relations": [],
    }
    (kb_dir / "nist" / "tampered.json").write_text(json.dumps(tampered_doc), encoding="utf-8")

    manifest = {
        "manifest_version": "1.0",
        "sources": [
            {
                "doc_id": "UNREVIEWED-DOC",
                "path": "nist/draft.json",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "reviewed_status": "approved",
            },
            {
                "doc_id": "TAMPERED-DOC",
                "path": "nist/tampered.json",
                "sha256": "0" * 64,
                "reviewed_status": "approved",
            },
        ],
    }
    (kb_dir / "manifests" / "sources.json").write_text(json.dumps(manifest), encoding="utf-8")

    store = InMemoryGraphStore()
    report = seed_knowledge_base(store, kb_dir=kb_dir)
    assert report.documents_ingested == 0
    assert len(report.quarantined_items) == 2


# ---------------------------------------------------------------------------
# 2. Transactional Outbox -> Graph Projector (GRAPH-03)
# ---------------------------------------------------------------------------


def test_outbox_projector_idempotency_stale_quarantine_and_rebuild(
    isolated_env: tuple[TestClient, sessionmaker[Session], InMemoryGraphStore],
) -> None:
    _client, SessionLocal, store = isolated_env

    asset_id = uuid4()
    session_id = uuid4()
    finding_id = uuid4()
    capture_id = uuid4()
    tenant_b_asset = uuid4()

    with SessionLocal() as db:
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="SessionObserved",
            aggregate_id=session_id,
            revision=2,
            actor_id="forensics-worker",
            correlation_id="corr-1",
            payload={
                "session_id": str(session_id),
                "asset_id": str(asset_id),
                "dst_hostname": "mail.lab.test",
                "protocol": "SMTP",
                "tls_version": "TLS 1.3",
                "negotiated_kex": "X25519",
                "offered_algorithms": ["X25519", "ECDHE-P256"],
                "capture_id": str(capture_id),
                "capture_sha256": "a" * 64,
                "visibility": "partial",
            },
        )
        # Out-of-order older revision for same session must NOT overwrite revision 2
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="session.observed",
            aggregate_id=session_id,
            revision=1,
            actor_id="forensics-worker",
            correlation_id="corr-2",
            payload={
                "session_id": str(session_id),
                "asset_id": str(asset_id),
                "protocol": "SMTP",
                "tls_version": "TLS 1.0",
            },
        )
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="FindingCreated",
            aggregate_id=finding_id,
            revision=1,
            actor_id="forensics-worker",
            correlation_id="corr-3",
            payload={
                "finding_id": str(finding_id),
                "asset_id": str(asset_id),
                "session_id": str(session_id),
                "rule_id": "KEX_CLASSICAL",
                "rule_version": "v1",
                "severity": "high",
                "status": "open",
                "evidence_ids": [str(capture_id)],
            },
        )
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="session.observed",
            aggregate_id=uuid4(),
            revision=1,
            actor_id="unknown",
            correlation_id="corr-bad",
            schema_version="9.9",
            payload={},
        )
        # Tenant B record must remain isolated
        emit_outbox_event(
            db,
            tenant_id=TENANT_B_ID,
            event_type="risk.assessed",
            aggregate_id=tenant_b_asset,
            revision=1,
            actor_id="risk-worker",
            correlation_id="corr-b",
            payload={
                "asset_id": str(tenant_b_asset),
                "dimension_scores": {"transport": 80.0},
                "coverage_ratio": 0.9,
            },
        )
        db.commit()

        stats = sync_pending_outbox(db, store=store)
        assert stats.processed == 3
        assert stats.skipped_stale == 1
        assert stats.quarantined == 1
        assert stats.failed == 0

        # Ensure revision 2 TLS 1.3 was preserved over stale revision 1 TLS 1.0
        sess_node = store.get_node(
            label="NetworkSession",
            key_field="node_key",
            key_value=f"{TENANT_A_ID}:NetworkSession:{session_id}",
        )
        assert sess_node is not None
        assert sess_node["properties"]["tls_version"] == "TLS 1.3"
        assert sess_node["properties"]["revision"] == 2

        # Distinct NEGOTIATES vs OFFERS edges
        rel_types = {rel for (_s, rel, _d) in store.edges}
        assert "NEGOTIATES" in rel_types
        assert "OFFERS" in rel_types

        # Unknown schema event quarantined in Postgres
        quarantined_rows = db.query(OutboxEvent).filter_by(publish_state="quarantined").all()
        assert len(quarantined_rows) == 1

        # Rebuild tenant A graph without deleting public docs or tenant B
        rebuild_stats = GraphProjector(store).rebuild_tenant_graph(db, tenant_id=TENANT_A_ID)
        assert rebuild_stats.processed >= 2
        assert (
            store.get_node(
                label="Asset",
                key_field="node_key",
                key_value=f"{TENANT_B_ID}:Asset:{tenant_b_asset}",
            )
            is not None
        )
        assert store.get_node(label="Standard", key_field="canonical_id", key_value="NIST-FIPS-203") is not None


# ---------------------------------------------------------------------------
# 3. Hybrid GraphRAG & Tenant Isolation (GRAPH-04, GRAPH-05)
# ---------------------------------------------------------------------------


def test_graph_query_exposure_path_tenant_isolation_and_knowledge_search(
    isolated_env: tuple[TestClient, sessionmaker[Session], InMemoryGraphStore],
) -> None:
    client, SessionLocal, store = isolated_env

    asset_id = uuid4()
    session_id = uuid4()
    finding_id = uuid4()
    capture_id = uuid4()

    with SessionLocal() as db:
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="session.observed",
            aggregate_id=session_id,
            revision=1,
            actor_id="worker",
            correlation_id="c1",
            payload={
                "session_id": str(session_id),
                "asset_id": str(asset_id),
                "dst_hostname": "postfix.tenant-a.test",
                "protocol": "SMTP",
                "tls_version": "TLS 1.3",
                "negotiated_kex": "X25519",
                "capture_id": str(capture_id),
                "capture_sha256": "b" * 64,
            },
        )
        emit_outbox_event(
            db,
            tenant_id=TENANT_A_ID,
            event_type="finding.created",
            aggregate_id=finding_id,
            revision=1,
            actor_id="worker",
            correlation_id="c2",
            payload={
                "finding_id": str(finding_id),
                "asset_id": str(asset_id),
                "session_id": str(session_id),
                "rule_id": "KEX_CLASSICAL",
                "severity": "high",
                "evidence_ids": [str(capture_id)],
            },
        )
        db.commit()
        sync_pending_outbox(db, store=store)

    tok_a = _token(client, "tenant-a", "analyst")
    tok_b = _token(client, "tenant-b", "analyst")

    # Catalogue lists all 5 frozen Sprint 1 templates
    tpl_resp = client.get(
        "/api/v1/graph/templates",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert tpl_resp.status_code == 200
    assert len(tpl_resp.json()) == 5

    # Tenant A sees Asset -> NetworkSession -> CryptoAlgorithm -> Threat -> Standard/Remediation
    resp_a = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": str(asset_id)},
            "max_depth": 3,
        },
    )
    assert resp_a.status_code == 200
    body_a = resp_a.json()
    node_ids = {n["id"] for n in body_a["nodes"]}
    assert any("Asset" in n["labels"] for n in body_a["nodes"])
    assert any("NetworkSession" in n["labels"] for n in body_a["nodes"])
    assert "CryptoAlgorithm:X25519" in node_ids
    assert "Standard:NIST-FIPS-203" in node_ids
    assert len(body_a["evidence_refs"]) >= 1

    # Tenant B querying the same asset_id gets ZERO nodes (tenant isolation)
    resp_b_iso = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": str(asset_id)},
            "max_depth": 3,
        },
    )
    assert resp_b_iso.status_code == 200
    assert resp_b_iso.json()["nodes"] == []

    # Tenant B trying to spoof tenant_id in params is explicitly rejected (422)
    resp_b = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": str(asset_id), "tenant_id": str(TENANT_A_ID)},
            "max_depth": 3,
        },
    )
    assert resp_b.status_code == 422
    assert resp_b.json()["error"]["code"] == "GRAPH_TEMPLATE_PARAM_FORBIDDEN"

    # Unknown template rejected by closed Pydantic Literal enum
    bad_tpl = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"template_id": "raw_cypher", "params": {}, "max_depth": 2},
    )
    assert bad_tpl.status_code == 422

    # Depth > 3 rejected by schema validation
    bad_depth = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"template_id": "asset_exposure_paths", "params": {"asset_id": str(asset_id)}, "max_depth": 4},
    )
    assert bad_depth.status_code == 422

    # Injection pattern rejected
    bad_param = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "template_id": "affected_assets_by_algorithm",
            "params": {"algorithm_id": "X25519; MATCH (n) DETACH DELETE n"},
            "max_depth": 2,
        },
    )
    assert bad_param.status_code == 422
    assert bad_param.json()["error"]["code"] == "INVALID_GRAPH_PARAMS"

    # Exact identifier + semantic knowledge search
    search_exact = client.post(
        "/api/v1/knowledge/search",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"query": "FIPS 203 ML-KEM-768 HNDL", "top_k": 3},
    )
    assert search_exact.status_code == 200
    s_data = search_exact.json()
    assert len(s_data["citations"]) >= 1
    assert s_data["citations"][0]["doc_id"] == "NIST-FIPS-203"
    assert len(s_data["subgraph"]["nodes"]) >= 1

    search_semantic = client.post(
        "/api/v1/knowledge/search",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"query": "harvest now decrypt later quantum email", "top_k": 3},
    )
    assert search_semantic.status_code == 200
    assert len(search_semantic.json()["citations"]) >= 1


# ---------------------------------------------------------------------------
# 4. Central Key Directory (KEY-01)
# ---------------------------------------------------------------------------


def test_identity_enrollment_pop_rotation_revocation_and_isolation(
    isolated_env: tuple[TestClient, sessionmaker[Session], InMemoryGraphStore],
) -> None:
    client, SessionLocal, _store = isolated_env
    ep_tok_a = _token(client, "tenant-a", "endpoint")
    analyst_tok_a = _token(client, "tenant-a", "analyst")
    admin_tok_a = _token(client, "tenant-a", "admin")
    analyst_tok_b = _token(client, "tenant-b", "analyst")

    alice_bundle = {
        "ml_kem_768_pk": "bWwta2VtLTc2OC1wdWJsaWM=",
        "x25519_pk": "eDI1NTE5LXB1YmxpYy1rZXk=",
        "ml_dsa_65_pk": "bWwtZHNhLTY1LXB1YmxpYw==",
    }
    alice_pop = compute_lab_pop("alice@lab.test", "HYBRID_PQC_V1", alice_bundle)

    # Enroll Alice with Idempotency-Key
    enroll = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_tok_a}", "Idempotency-Key": "enroll-alice-1"},
        json={
            "email": "Alice@Lab.Test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": alice_bundle,
            "proof_of_possession": alice_pop,
        },
    )
    assert enroll.status_code == 201
    alice_data = enroll.json()
    alice_id = alice_data["id"]
    assert alice_data["email"] == "alice@lab.test"
    assert alice_data["key_epoch"] == 1
    assert alice_data["fingerprint"] == compute_bundle_fingerprint(alice_bundle)

    # Idempotent replay returns same record
    enroll_replay = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_tok_a}", "Idempotency-Key": "enroll-alice-1"},
        json={
            "email": "alice@lab.test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": alice_bundle,
            "proof_of_possession": alice_pop,
        },
    )
    assert enroll_replay.status_code == 201
    assert enroll_replay.json()["id"] == alice_id

    # Ed25519 cryptographic PoP verification for Bob
    bob_sk = Ed25519PrivateKey.generate()
    bob_pk_b64 = base64.b64encode(
        bob_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    bob_bundle = {"ed25519_pk": bob_pk_b64, "ml_kem_768_pk": "Ym9iLWtlbQ=="}
    bob_fp = compute_bundle_fingerprint(bob_bundle)
    bob_sig = bob_sk.sign(f"cipheriq-pop-v1:bob@lab.test:HYBRID_PQC_V1:{bob_fp}".encode())
    bob_pop = f"ed25519:{base64.b64encode(bob_sig).decode('ascii')}"

    bob_resp = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_tok_a}"},
        json={
            "email": "bob@lab.test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": bob_bundle,
            "proof_of_possession": bob_pop,
        },
    )
    assert bob_resp.status_code == 201

    # Lookup works in tenant A, returns 404 in tenant B
    lookup_a = client.get(
        "/api/v1/keys/alice@lab.test",
        headers={"Authorization": f"Bearer {analyst_tok_a}"},
    )
    assert lookup_a.status_code == 200
    assert lookup_a.json()["fingerprint"] == alice_data["fingerprint"]

    lookup_b = client.get(
        "/api/v1/keys/alice@lab.test",
        headers={"Authorization": f"Bearer {analyst_tok_b}"},
    )
    assert lookup_b.status_code == 404

    # List endpoint + email prefix filter for /keys UI
    list_resp = client.get(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {analyst_tok_a}"},
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 2

    prefix_resp = client.get(
        "/api/v1/identities",
        params={"email": "ali"},
        headers={"Authorization": f"Bearer {analyst_tok_a}"},
    )
    assert prefix_resp.status_code == 200
    assert prefix_resp.json()["total"] == 1
    assert prefix_resp.json()["items"][0]["email"] == "alice@lab.test"

    # Reject private key material in bundle
    priv_reject = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_tok_a}"},
        json={
            "email": "eve@lab.test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": {"private_key": "secret", "x25519_pk": "abc"},
            "proof_of_possession": "sha256:" + "0" * 64,
        },
    )
    assert priv_reject.status_code == 422
    assert priv_reject.json()["error"]["code"] == "PRIVATE_KEY_FORBIDDEN"

    # Reject invalid PoP
    bad_pop = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_tok_a}"},
        json={
            "email": "eve@lab.test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": {"x25519_pk": "abc"},
            "proof_of_possession": "sha256:" + "f" * 64,
        },
    )
    assert bad_pop.status_code == 400
    assert bad_pop.json()["error"]["code"] == "INVALID_PROOF_OF_POSSESSION"

    # Rotate Alice's key to epoch 2
    alice_bundle_v2 = {
        "ml_kem_768_pk": "bWwta2VtLTc2OC1wdWJsaWMtdjI=",
        "x25519_pk": "eDI1NTE5LXB1YmxpYy1rZXktdjI=",
        "ml_dsa_65_pk": "bWwtZHNhLTY1LXB1YmxpYy12Mg==",
    }
    alice_pop_v2 = compute_lab_pop("alice@lab.test", "HYBRID_PQC_V1", alice_bundle_v2)

    rot = client.post(
        f"/api/v1/identities/{alice_id}/rotate",
        headers={"Authorization": f"Bearer {ep_tok_a}"},
        json={
            "public_bundle": alice_bundle_v2,
            "proof_of_possession": alice_pop_v2,
            "expected_version": 1,
        },
    )
    assert rot.status_code == 200
    rot_data = rot.json()
    assert rot_data["key_epoch"] == 2
    alice_v2_id = rot_data["id"]

    # Stale expected_version fails
    stale_rot = client.post(
        f"/api/v1/identities/{alice_id}/rotate",
        headers={"Authorization": f"Bearer {ep_tok_a}"},
        json={
            "public_bundle": alice_bundle_v2,
            "proof_of_possession": alice_pop_v2,
            "expected_version": 1,
        },
    )
    assert stale_rot.status_code == 409

    # Analyst cannot revoke (RBAC 403)
    analyst_rev = client.post(
        f"/api/v1/identities/{alice_v2_id}/revoke",
        headers={"Authorization": f"Bearer {analyst_tok_a}"},
        json={"key_id": alice_v2_id, "reason": "compromised", "expected_version": 2},
    )
    assert analyst_rev.status_code == 403

    # Admin revokes Alice epoch 2
    rev = client.post(
        f"/api/v1/identities/{alice_v2_id}/revoke",
        headers={"Authorization": f"Bearer {admin_tok_a}"},
        json={"key_id": alice_v2_id, "reason": "compromised laptop", "expected_version": 2},
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    # Lookup after revocation fails closed with 409 KEY_REVOKED
    revoked_lookup = client.get(
        "/api/v1/keys/alice@lab.test",
        headers={"Authorization": f"Bearer {analyst_tok_a}"},
    )
    assert revoked_lookup.status_code == 409
    assert revoked_lookup.json()["error"]["code"] == "KEY_REVOKED"

    # Outbox events emitted for enroll, rotate, revoke
    with SessionLocal() as db:
        ev_types = [e.event_type for e in db.query(OutboxEvent).all()]
        assert "identity.enrolled" in ev_types
        assert "key.rotated" in ev_types
        assert "key.revoked" in ev_types


# ---------------------------------------------------------------------------
# 5. Policy Engine & Endpoint Policy / Telemetry (POL-01)
# ---------------------------------------------------------------------------


def test_policy_lifecycle_deny_wins_fail_closed_and_endpoint_snapshot(
    isolated_env: tuple[TestClient, sessionmaker[Session], InMemoryGraphStore],
) -> None:
    client, SessionLocal, _store = isolated_env
    admin_tok = _token(client, "tenant-a", "admin")
    ep_tok = _token(client, "tenant-a", "endpoint")
    viewer_tok = _token(client, "tenant-a", "viewer")

    engine = PolicyEngine()

    # No active policy -> fails closed
    with SessionLocal() as db:
        no_pol = engine.evaluate_policy(db, tenant_id=TENANT_A_ID, subject="mail.outbound")
        assert no_pol.decision == "deny"
        assert no_pol.reason == "NO_ACTIVE_POLICY_FAIL_CLOSED"

    # Create and activate allow policy requiring HYBRID_PQC_V1
    draft_resp = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={
            "name": "require-hybrid-pqc",
            "subject": "mail.outbound",
            "conditions": {
                "effect": "allow",
                "required_profile": "HYBRID_PQC_V1",
                "allow_legacy_fallback": False,
                "precedence": 100,
            },
        },
    )
    assert draft_resp.status_code == 201
    pol_id = draft_resp.json()["id"]
    assert draft_resp.json()["version"] == 1
    assert draft_resp.json()["status"] == "draft"

    # Stale expected_version rejected
    bad_act = client.post(
        f"/api/v1/policies/{pol_id}/activate",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"expected_version": 99},
    )
    assert bad_act.status_code == 409

    act_resp = client.post(
        f"/api/v1/policies/{pol_id}/activate",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"expected_version": 1},
    )
    assert act_resp.status_code == 200
    assert act_resp.json()["status"] == "active"

    # Compatible recipient allowed; incompatible recipient held (fail closed)
    with SessionLocal() as db:
        ok_dec = engine.evaluate_policy(
            db,
            tenant_id=TENANT_A_ID,
            subject="mail.outbound",
            requested_profile="HYBRID_PQC_V1",
            recipient_compatible=True,
        )
        assert ok_dec.decision == "allow"

        hold_dec = engine.evaluate_policy(
            db,
            tenant_id=TENANT_A_ID,
            subject="mail.outbound",
            requested_profile="HYBRID_PQC_V1",
            recipient_compatible=False,
        )
        assert hold_dec.decision == "hold"
        assert hold_dec.reason == "REQUIRED_PQC_INCOMPATIBLE_RECIPIENT"

    # Create higher-precedence allow v2 (archives v1) + lower-precedence deny policy -> deny wins
    draft_v2 = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={
            "name": "require-hybrid-pqc",
            "subject": "mail.outbound",
            "conditions": {
                "effect": "allow",
                "required_profile": "HYBRID_PQC_V1",
                "precedence": 500,
            },
        },
    )
    assert draft_v2.status_code == 201
    assert draft_v2.json()["version"] == 2
    client.post(
        f"/api/v1/policies/{draft_v2.json()['id']}/activate",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"expected_version": 2},
    )

    deny_draft = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={
            "name": "block-outbound-incident",
            "subject": "mail.outbound",
            "conditions": {"effect": "deny", "precedence": 10},
        },
    )
    client.post(
        f"/api/v1/policies/{deny_draft.json()['id']}/activate",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"expected_version": 1},
    )

    with SessionLocal() as db:
        deny_dec = engine.evaluate_policy(
            db,
            tenant_id=TENANT_A_ID,
            subject="mail.outbound",
            requested_profile="HYBRID_PQC_V1",
            recipient_compatible=True,
        )
        assert deny_dec.decision == "deny"
        assert deny_dec.reason == "EXPLICIT_POLICY_DENY"

    # Expired legacy exception fails closed
    with SessionLocal() as db:
        from app.auth.rbac import AuthContext

        admin_auth = AuthContext(
            tenant_id=TENANT_A_ID,
            actor_id="admin@tenant-a.local",
            role="admin",
            request_id="r-exp",
        )
        past_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        exp_draft = engine.create_draft(
            db,
            auth=admin_auth,
            body=PolicyDraftRequest(
                name="temp-legacy-exc",
                subject="mail.legacy",
                conditions={
                    "effect": "allow",
                    "allow_legacy_fallback": True,
                    "expires_at": past_iso,
                },
            ),
        )
        with pytest.raises(Exception) as exc_info:
            engine.activate_policy(
                db,
                auth=admin_auth,
                policy_id=exp_draft.id,
                body=PolicyActivateRequest(expected_version=1),
            )
        assert "POLICY_EXPIRED" in str(exc_info.value.code)

    # Signed endpoint policy snapshot
    snap_resp = client.get(
        "/api/v1/endpoint/policies",
        headers={"Authorization": f"Bearer {ep_tok}"},
    )
    assert snap_resp.status_code == 200
    snap = snap_resp.json()
    assert snap["policy_version"] >= 1
    assert len(snap["policies"]) >= 1

    # Verify HMAC signature matches canonical snapshot payload
    issued_raw = snap["issued_at"].replace("Z", "+00:00")
    canonical = json.dumps(
        {
            "tenant_id": str(TENANT_A_ID),
            "policy_version": snap["policy_version"],
            "issued_at": datetime.fromisoformat(issued_raw).isoformat(),
            "policies": snap["policies"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    expected_sig = hmac.new(
        get_settings().auth_secret_key.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()
    assert hmac.compare_digest(snap["signature"], expected_sig)

    # Endpoint metadata telemetry + deduplication
    tel_payload = {
        "dedup_id": "tel-msg-001",
        "endpoint_id": "alice-laptop",
        "message_id": "<msg-001@lab.test>",
        "profile": "HYBRID_PQC_V1",
        "outcome": "protected",
        "policy_version": 2,
    }
    tel_1 = client.post(
        "/api/v1/endpoint/telemetry",
        headers={"Authorization": f"Bearer {ep_tok}"},
        json=tel_payload,
    )
    assert tel_1.status_code == 200
    assert tel_1.json()["accepted"] is True

    tel_dup = client.post(
        "/api/v1/endpoint/telemetry",
        headers={"Authorization": f"Bearer {ep_tok}"},
        json=tel_payload,
    )
    assert tel_dup.status_code == 200

    tel_conflict = client.post(
        "/api/v1/endpoint/telemetry",
        headers={"Authorization": f"Bearer {ep_tok}"},
        json={**tel_payload, "outcome": "failed"},
    )
    assert tel_conflict.status_code == 409

    # List policies visible to viewer
    list_pol = client.get("/api/v1/policies", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert list_pol.status_code == 200
    assert list_pol.json()["total"] == 4
