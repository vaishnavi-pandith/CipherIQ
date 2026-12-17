"""Integrated Sprint 1 E2E test connecting Dev 1 (Cyber Range, Forensics, Risk) and Dev 2 (Outbox Projector, GraphRAG, Key Directory, Policy)."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import get_db, get_session_factory
from app.core.object_store import LocalObjectStore
from app.forensics.ingest import get_object_store
from app.knowledge import InMemoryGraphStore, seed_knowledge_base
from app.knowledge.store import get_graph_store
from app.main import app
from app.models import Base
from app.policies import compute_lab_pop

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "cyber-range" / "scenarios"))
from generate_fixtures import generate_all_scenarios  # noqa: E402


@pytest.fixture()
def integrated_env(tmp_path: Path) -> Generator[dict[str, object], None, None]:
    db_path = tmp_path / "integrated_sprint1.db"
    engine = create_engine(
        f"sqlite+pysqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    object_store = LocalObjectStore(tmp_path / "objectstore")

    graph_store = InMemoryGraphStore()
    kb_report = seed_knowledge_base(graph_store)
    assert kb_report.documents_ingested == 5

    def override_get_db() -> Generator[Session, None, None]:
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: session_local
    app.dependency_overrides[get_object_store] = lambda: object_store
    app.dependency_overrides[get_graph_store] = lambda: graph_store

    captures_dir = tmp_path / "captures"
    manifest_path = tmp_path / "sprint1_manifest.json"
    generate_all_scenarios(captures_dir=captures_dir, manifest_path=manifest_path)

    with TestClient(app) as client:
        yield {
            "client": client,
            "captures_dir": captures_dir,
            "graph_store": graph_store,
        }

    app.dependency_overrides.clear()
    engine.dispose()


def _token(client: TestClient, tenant_slug: str, role: str) -> str:
    resp = client.post(
        "/api/v1/auth/dev-token",
        json={"tenant_slug": tenant_slug, "role": role},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def test_dev1_pcap_to_dev2_graphrag_risk_and_policy_pipeline(
    integrated_env: dict[str, object],
) -> None:
    client: TestClient = integrated_env["client"]  # type: ignore[assignment]
    captures_dir: Path = integrated_env["captures_dir"]  # type: ignore[assignment]

    analyst_a = _token(client, "tenant-a", "analyst")
    analyst_b = _token(client, "tenant-b", "analyst")
    admin_a = _token(client, "tenant-a", "admin")
    ep_a = _token(client, "tenant-a", "endpoint")

    scope_id = str(uuid4())

    # 1. Upload S01 (TLS 1.3 + classical X25519) & S02 (plaintext SMTP) via Dev 1
    for fname in ("s01_tls13_classical.pcap", "s02_plaintext_smtp.pcap"):
        pcap_bytes = (captures_dir / fname).read_bytes()
        up = client.post(
            "/api/v1/captures",
            headers={"Authorization": f"Bearer {analyst_a}"},
            data={"scope_id": scope_id},
            files={"file": (fname, pcap_bytes, "application/vnd.tcpdump.pcap")},
        )
        assert up.status_code == 202, up.text
        job = client.get(
            f"/api/v1/jobs/{up.json()['job_id']}",
            headers={"Authorization": f"Bearer {analyst_a}"},
        )
        assert job.status_code == 200
        assert job.json()["status"] == "completed"

    # 2. Verify Dev 1 sessions, findings, and 5-dimension risk posture
    assets = client.get(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {analyst_a}"},
    ).json()["items"]
    assert len(assets) >= 1
    asset_id = assets[0]["id"]

    findings = client.get(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {analyst_a}"},
    ).json()["items"]
    rule_ids = {f["rule_id"] for f in findings}
    assert {"KEX_CLASSICAL", "OBSERVABILITY_GAP", "MAIL_PLAINTEXT"}.issubset(rule_ids)
    kex_finding = next(f for f in findings if f["rule_id"] == "KEX_CLASSICAL")
    asset_id = kex_finding["asset_id"]

    posture = client.get(
        "/api/v1/risk/posture",
        headers={"Authorization": f"Bearer {analyst_a}"},
    ).json()
    assert posture["overall_status"] in {"critical", "failed", "partial"}
    assert any("MAIL_PLAINTEXT" in item for item in posture["critical_overrides"])

    readiness = client.get(
        "/api/v1/quantum/readiness",
        headers={"Authorization": f"Bearer {analyst_a}"},
    ).json()
    assert len(readiness["dependencies"]) >= 1

    # 3. Dev 2 GraphRAG auto-projects Dev 1's OutboxEvents and traverses Asset -> Session -> X25519 -> Threat/Standard
    exposure = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {analyst_a}"},
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": asset_id},
            "max_depth": 3,
        },
    )
    assert exposure.status_code == 200, exposure.text
    exp_body = exposure.json()
    exp_node_ids = {n["id"] for n in exp_body["nodes"]}
    assert any("Asset" in n["labels"] for n in exp_body["nodes"])
    assert any("NetworkSession" in n["labels"] for n in exp_body["nodes"])
    assert "CryptoAlgorithm:X25519" in exp_node_ids
    assert "Threat:HNDL-THREAT-001" in exp_node_ids
    assert "Standard:NIST-FIPS-203" in exp_node_ids
    assert "Remediation:REM-HYBRID-PQC-V1" in exp_node_ids
    assert len(exp_body["evidence_refs"]) >= 1

    # 4. Affected assets by classical X25519 & finding evidence subgraph
    affected = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {analyst_a}"},
        json={
            "template_id": "affected_assets_by_algorithm",
            "params": {"algorithm_id": "X25519"},
            "max_depth": 2,
        },
    )
    assert affected.status_code == 200
    assert any("Asset" in n["labels"] for n in affected.json()["nodes"])

    finding_sub = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {analyst_a}"},
        json={
            "template_id": "finding_evidence",
            "params": {"finding_id": kex_finding["id"]},
            "max_depth": 3,
        },
    )
    assert finding_sub.status_code == 200
    assert "Standard:NIST-FIPS-203" in {n["id"] for n in finding_sub.json()["nodes"]}

    # 5. Knowledge search with NIST/RFC citation + subgraph
    kb = client.post(
        "/api/v1/knowledge/search",
        headers={"Authorization": f"Bearer {analyst_a}"},
        json={"query": "TLS 1.3: FIPS 203 ML-KEM-768 HNDL", "top_k": 3},
    )
    assert kb.status_code == 200
    assert kb.json()["citations"][0]["doc_id"] == "NIST-FIPS-203"

    # 6. Cross-tenant isolation across Dev 1 + Dev 2 routes
    assert (
        client.get("/api/v1/captures", headers={"Authorization": f"Bearer {analyst_b}"}).json()["items"]
        == []
    )
    assert (
        client.get("/api/v1/findings", headers={"Authorization": f"Bearer {analyst_b}"}).json()["items"]
        == []
    )
    iso_graph = client.post(
        "/api/v1/graph/query",
        headers={"Authorization": f"Bearer {analyst_b}"},
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": asset_id},
            "max_depth": 3,
        },
    )
    assert iso_graph.status_code == 200
    assert iso_graph.json()["nodes"] == []

    # 7. Dev 2 key enrollment + policy snapshot sanity alongside Dev 1
    bundle = {"ml_kem_768_pk": "bWxrZW0=", "x25519_pk": "eDI1NTE5"}
    enroll = client.post(
        "/api/v1/identities",
        headers={"Authorization": f"Bearer {ep_a}"},
        json={
            "email": "alice@cipheriq.test",
            "profile": "HYBRID_PQC_V1",
            "public_bundle": bundle,
            "proof_of_possession": compute_lab_pop("alice@cipheriq.test", "HYBRID_PQC_V1", bundle),
        },
    )
    assert enroll.status_code == 201

    pol = client.post(
        "/api/v1/policies",
        headers={"Authorization": f"Bearer {admin_a}"},
        json={
            "name": "require-hybrid-pqc",
            "subject": "mail.outbound",
            "conditions": {"effect": "allow", "required_profile": "HYBRID_PQC_V1"},
        },
    )
    assert pol.status_code == 201
    act = client.post(
        f"/api/v1/policies/{pol.json()['id']}/activate",
        headers={"Authorization": f"Bearer {admin_a}"},
        json={"expected_version": 1},
    )
    assert act.status_code == 200
    snap = client.get(
        "/api/v1/endpoint/policies",
        headers={"Authorization": f"Bearer {ep_a}"},
    )
    assert snap.status_code == 200
    assert snap.json()["policy_version"] == 1
