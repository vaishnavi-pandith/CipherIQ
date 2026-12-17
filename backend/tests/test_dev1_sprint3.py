"""Dev 1 Sprint 3: M04 anomaly engine, NET-02 active probe guards, RISK-03 roadmap, parser fixes.

NOT YET RUN on the authoring machine (no Docker); written to run under `pytest -q` in CI.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import socket
import threading
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.auth.rbac import TENANT_A_ID
from app.core.database import get_db, get_session_factory
from app.core.errors import AppError
from app.core.object_store import LocalObjectStore
from app.forensics.active_probe import AuthorizedTarget, authorize_target, run_probe
from app.forensics.ingest import get_object_store
from app.forensics.pcap_parser import parse_pcap_bytes
from app.main import app
from app.ml_engine import registry as registry_module
from app.ml_engine.features import ALL_FEATURES, FEATURE_VIEW, SessionRecord, extract_batch
from app.ml_engine.iforest import IsolationForest
from app.ml_engine.model import parse_artifact, score_row
from app.ml_engine.registry import MODELS_DIR, ModelRegistry
from app.models import Asset, Base, Finding
from app.risk_engine.roadmap import MigrationRoadmapService
from ml_training.synthetic_range import RunSpec, build_run

LAB_SCOPE = ["127.0.0.1/32", "172.28.0.0/16", "cyber-range"]
GLOBAL_SCOPE = "127.0.0.1/32,172.28.0.0/16,cyber-range"


# ----------------------------------------------------------------- fixtures ---------------
@pytest.fixture()
def env(tmp_path: Path) -> Generator[dict[str, object], None, None]:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 's3.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    store = LocalObjectStore(tmp_path / "objectstore")

    def override_get_db() -> Generator[Session, None, None]:
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: session_local
    app.dependency_overrides[get_object_store] = lambda: store
    previous = registry_module._REGISTRY
    registry_module._REGISTRY = ModelRegistry(state_dir=tmp_path / "ml-state")
    yield {"client": TestClient(app), "session_local": session_local, "tmp": tmp_path}
    registry_module._REGISTRY = previous
    app.dependency_overrides.clear()
    engine.dispose()


def _token(client: TestClient, role: str = "analyst", tenant: str = "tenant-a") -> dict[str, str]:
    resp = client.post("/api/v1/auth/dev-token", json={"tenant_slug": tenant, "role": role})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _range_pcap(families: tuple[str, ...] = ("downgrade_probe_burst",), seed: int = 4242) -> tuple[bytes, dict[str, str]]:
    gen = build_run(RunSpec(run_id="t", split="test", topology="lan-hybrid", seed=seed, families=families), 3)
    return gen.pcap, gen.labels


def _upload(client: TestClient, headers: dict[str, str], data: bytes) -> str:
    resp = client.post(
        "/api/v1/captures",
        headers=headers,
        files={"file": ("range.pcap", io.BytesIO(data), "application/vnd.tcpdump.pcap")},
        data={"scope_id": str(uuid4())},
    )
    assert resp.status_code == 202, resp.text
    return str(resp.json()["capture_id"])


# ----------------------------------------------------------------- parser fixes -----------
def test_parser_flow_stats_and_imap_starttls_classification() -> None:
    pcap, labels = _range_pcap(families=())
    sessions = parse_pcap_bytes(pcap)
    assert len(sessions) == len(labels)
    for s in sessions:
        fs = s.tls_fields["flow_stats"]
        assert fs["schema"] == "flow-stats/1"
        assert fs["syn_observed"] is True
        assert fs["tcp_rtt_ms"] is not None and fs["tcp_rtt_ms"] >= 0
        if s.dst_port == 143:
            # Tagged "a001 STARTTLS" must count as a request and the stream must be IMAP, not SMTP.
            assert s.protocol == "IMAP+STARTTLS"
            assert s.tls_fields["starttls_requested"] is True
            assert fs["starttls_upgrade_ms"] is not None


def test_parser_does_not_store_payload_bytes_in_flow_stats() -> None:
    pcap, _ = _range_pcap(families=("starttls_strip",))
    for s in parse_pcap_bytes(pcap):
        blob = json.dumps(s.tls_fields["flow_stats"])
        assert "synthetic lab text" not in blob and "MAIL FROM" not in blob


# ----------------------------------------------------------------- ML engine --------------
def test_iforest_is_deterministic_and_roundtrips_json() -> None:
    rows = [[float(i % 7), float((i * 3) % 11)] for i in range(300)]
    a = IsolationForest.fit(rows, n_trees=20, sample_size=64, seed=7)
    b = IsolationForest.fit(rows, n_trees=20, sample_size=64, seed=7)
    assert a.to_dict() == b.to_dict()
    c = IsolationForest.from_dict(json.loads(json.dumps(a.to_dict())))
    assert c.score([3.0, 4.0]) == pytest.approx(a.score([3.0, 4.0]))
    assert a.score([50.0, -40.0]) > a.score([3.0, 4.0])


def test_iforest_rejects_malformed_tree() -> None:
    bad = {"n_trees": 1, "sample_size": 8, "n_features": 2,
           "trees": [{"f": [0, -1, -1], "t": [1.0, 0, 0], "l": [0, -1, -1], "r": [2, -1, -1], "n": [8, 4, 4]}]}
    with pytest.raises(ValueError):
        IsolationForest.from_dict(bad)  # left child points backwards -> potential loop


def test_registry_artifacts_verify_and_tamper_is_refused(tmp_path: Path) -> None:
    reg = ModelRegistry(state_dir=tmp_path)
    for entry in reg.manifest()["models"]:
        model = reg.load(entry["version"])
        assert model.sha256 == entry["sha256"]
        assert set(model.features) <= set(ALL_FEATURES)
    raw = (MODELS_DIR / "iforest-v2.json").read_bytes()
    tampered = raw.replace(b'"threshold":', b'"threshold": ', 1)
    with pytest.raises(ValueError):
        parse_artifact(tampered, expected_sha256=reg.entry("iforest-v2")["sha256"], version="iforest-v2")
    with pytest.raises(ValueError):
        parse_artifact(raw, expected_sha256=None, version="iforest-v1")  # version mismatch


def test_every_feature_has_a_view_and_no_identifiers() -> None:
    assert set(FEATURE_VIEW) == set(ALL_FEATURES)
    for name in ALL_FEATURES:
        assert not any(tok in name for tok in ("ip", "port", "host", "sni", "label"))


def test_probe_burst_scores_anomalous_with_explanation() -> None:
    pcap, labels = _range_pcap()
    parsed = parse_pcap_bytes(pcap)
    rows = extract_batch(
        SessionRecord(group_key="cap", server_key=f"{s.dst_ip}:{s.dst_port}", observed_at=s.observed_at,
                      protocol=s.protocol, tls_fields=s.tls_fields, ref=s.stream_id, client_key=s.src_ip)
        for s in parsed
    )
    model = ModelRegistry().load("iforest-v2")
    probe = [score_row(r, model) for r in rows if labels[r.ref] == "downgrade_probe_burst"]
    assert probe and sum(p["flagged"] for p in probe) / len(probe) >= 0.8
    top = probe[0]
    assert top["verdict"] in {"anomalous", "borderline"}
    assert top["top_deviations"] and top["driving_view"] in {"protocol", "context", "timing", "volume"}
    assert top["recommended_action"] == "request_more_evidence"
    assert "not proof" in top["disclaimer"]


def test_missing_flow_stats_fails_closed_to_insufficient_evidence() -> None:
    rec = SessionRecord(group_key="g", server_key="s", observed_at=datetime.now(timezone.utc), protocol="SMTP",
                        tls_fields={"tls_observed": False, "packet_count": 10, "c2s_bytes": 1, "s2c_bytes": 1})
    row = extract_batch([rec])[0]
    result = score_row(row, ModelRegistry().load("iforest-v2"))
    assert result["verdict"] == "insufficient_evidence"
    assert result["score"] is None and result["flagged"] is False


def test_ml_api_card_scoring_rollback_and_tenant_isolation(env: dict[str, object]) -> None:
    client: TestClient = env["client"]  # type: ignore[assignment]
    analyst = _token(client)
    pcap, _ = _range_pcap()
    capture_id = _upload(client, analyst, pcap)

    card = client.get("/api/v1/ml/model", headers=analyst)
    assert card.status_code == 200
    assert card.json()["version"] == "iforest-v2" and card.json()["limitations"]

    anomalies = client.get(f"/api/v1/ml/anomalies?capture_id={capture_id}", headers=analyst)
    assert anomalies.status_code == 200
    body = anomalies.json()
    assert body["counts"].get("anomalous", 0) + body["counts"].get("borderline", 0) > 0
    session_id = body["items"][0]["session_id"]
    one = client.get(f"/api/v1/sessions/{session_id}/anomaly", headers=analyst)
    assert one.status_code == 200 and one.json()["model_version"] == "iforest-v2"

    # Tenant B cannot score tenant A's session.
    other = client.get(f"/api/v1/sessions/{session_id}/anomaly", headers=_token(client, tenant="tenant-b"))
    assert other.status_code == 404

    # Only admins roll back; the switch is audited and takes effect for the tenant.
    denied = client.post("/api/v1/ml/models/iforest-v1/activate", headers=analyst, json={"reason": "rollback drill"})
    assert denied.status_code == 403
    admin = _token(client, role="admin")
    rolled = client.post("/api/v1/ml/models/iforest-v1/activate", headers=admin, json={"reason": "rollback drill"})
    assert rolled.status_code == 200 and rolled.json()["previous_version"] == "iforest-v2"
    assert client.get("/api/v1/ml/models", headers=analyst).json()["active_version"] == "iforest-v1"
    assert client.get("/api/v1/ml/model", headers=_token(client, tenant="tenant-b")).json()["version"] == "iforest-v2"
    unknown = client.post("/api/v1/ml/models/iforest-v9/activate", headers=admin, json={"reason": "bogus version"})
    assert unknown.status_code == 404

    drift = client.get("/api/v1/ml/drift", headers=analyst)
    assert drift.status_code == 200 and drift.json()["status"] in {"stable", "watch", "drift", "insufficient_data"}


# ----------------------------------------------------------------- NET-02 probe -----------
def _resolver(answers: dict[str, list[str]]):
    return lambda host, port: answers[host]


def test_probe_scope_guard_allows_in_scope_private_target() -> None:
    target = authorize_target(hostname="mx.cyber-range", port=25, scope_targets=LAB_SCOPE, scope_expires_at=None,
                              global_scope=GLOBAL_SCOPE, resolver=_resolver({"mx.cyber-range": ["172.28.0.20"]}))
    assert target.pinned_ip == "172.28.0.20" and target.protocol == "smtp" and target.tls_mode == "starttls"


@pytest.mark.parametrize(
    ("host", "port", "answers", "code"),
    [
        ("meta.cyber-range", 25, ["169.254.169.254"], "PROBE_TARGET_FORBIDDEN"),
        ("mixed.cyber-range", 25, ["172.28.0.20", "8.8.8.8"], "PROBE_OUT_OF_SCOPE"),
        ("public.example", 25, ["93.184.216.34"], "PROBE_OUT_OF_SCOPE"),
        ("mx.cyber-range", 80, ["172.28.0.20"], "PROBE_PORT_NOT_ALLOWED"),
        ("http://mx.cyber-range/", 25, [], "PROBE_TARGET_INVALID"),
        ("user@mx.cyber-range", 25, [], "PROBE_TARGET_INVALID"),
    ],
)
def test_probe_scope_guard_denies(host: str, port: int, answers: list[str], code: str) -> None:
    with pytest.raises(AppError) as err:
        authorize_target(hostname=host, port=port, scope_targets=LAB_SCOPE, scope_expires_at=None,
                         global_scope=GLOBAL_SCOPE, resolver=_resolver({host: answers}))
    assert err.value.code == code


def test_probe_scope_guard_expired_scope_and_loopback_needs_explicit_cidr() -> None:
    with pytest.raises(AppError) as err:
        authorize_target(hostname="172.28.0.20", port=25, scope_targets=LAB_SCOPE,
                         scope_expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
                         global_scope=GLOBAL_SCOPE)
    assert err.value.code == "SCOPE_EXPIRED"
    with pytest.raises(AppError) as err:
        authorize_target(hostname="localhost.cyber-range", port=25, scope_targets=["cyber-range"],
                         scope_expires_at=None, global_scope=GLOBAL_SCOPE,
                         resolver=_resolver({"localhost.cyber-range": ["127.0.0.1"]}))
    assert err.value.code == "PROBE_OUT_OF_SCOPE"


def _scripted_smtp_server(lines: list[bytes]) -> tuple[socket.socket, threading.Thread]:
    client_side, server_side = socket.socketpair()

    def serve() -> None:
        with server_side:
            server_side.sendall(lines[0])
            buf = b""
            for reply in lines[1:]:
                while b"\n" not in buf:
                    chunk = server_side.recv(1024)
                    if not chunk:
                        return
                    buf += chunk
                _line, buf = buf.split(b"\n", 1)
                server_side.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return client_side, thread


def test_probe_records_missing_starttls_without_tls() -> None:
    sock, thread = _scripted_smtp_server([b"220 mx ESMTP\r\n", b"250-mx\r\n250 8BITMIME\r\n"])
    target = AuthorizedTarget("mx.cyber-range", 25, "172.28.0.20", ("172.28.0.20",), "172.28.0.0/16", "smtp", "starttls")
    obs = run_probe(target, connector=lambda ip, port, timeout: sock)
    thread.join(timeout=2)
    assert obs.status == "completed" and obs.banner_seen is True
    assert obs.starttls_advertised is False and obs.tls_version is None
    fields = obs.to_tls_fields()
    assert fields["source"] == "active_probe" and fields["tls_observed"] is False


def test_scans_endpoint_denies_out_of_scope_asset_before_queueing(env: dict[str, object]) -> None:
    client: TestClient = env["client"]  # type: ignore[assignment]
    session_local = env["session_local"]
    with session_local() as db:  # type: ignore[operator]
        asset = Asset(id=uuid4(), tenant_id=TENANT_A_ID, kind="mail_server", hostname="203.0.113.10",
                      criticality="high", confidentiality_years=10, extra_metadata={"port": 25})
        db.add(asset)
        db.commit()
        asset_id = asset.id
    resp = client.post("/api/v1/scans", headers=_token(client),
                       json={"asset_ids": [str(asset_id)], "scope_id": str(uuid4()), "profile": "smtp_tls_audit"})
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "PROBE_OUT_OF_SCOPE"
    bad_profile = client.post("/api/v1/scans", headers=_token(client),
                              json={"asset_ids": [str(asset_id)], "scope_id": str(uuid4()), "profile": "nmap"})
    assert bad_profile.status_code == 422


# ----------------------------------------------------------------- RISK-03 roadmap --------
def _finding(asset_id: UUID, rule: str, severity: str) -> Finding:
    return Finding(id=uuid4(), tenant_id=TENANT_A_ID, asset_id=asset_id, session_id=None, rule_id=rule,
                   rule_version="1", category="test", severity=severity, status="open", confidence=1.0,
                   visibility="verified", evidence_ids=[f"capture:x:{rule}"], recommendation_ids=[], details={},
                   observed_at=datetime.now(timezone.utc))


def test_roadmap_orders_by_dependency_and_flags_mosca_exposure(env: dict[str, object]) -> None:
    session_local = env["session_local"]
    with session_local() as db:  # type: ignore[operator]
        asset = Asset(id=uuid4(), tenant_id=TENANT_A_ID, kind="mail_server", hostname="mx.cyber-range",
                      criticality="high", confidentiality_years=12, extra_metadata={"port": 25})
        db.add(asset)
        db.add(_finding(asset.id, "MAIL_PLAINTEXT", "critical"))
        db.add(_finding(asset.id, "KEX_CLASSICAL", "medium"))
        db.commit()
        roadmap = MigrationRoadmapService(db).build(tenant_id=TENANT_A_ID, include_ml=False)

    items = {i["action_id"]: i for phase in roadmap["phases"] for i in phase["items"]}
    assert roadmap["hndl_exposure_status"] == "critical"
    assert items["A1_TRANSPORT_BASELINE"]["status"] == "ready"
    assert items["A6_HYBRID_TLS"]["status"] == "blocked"  # needs transport baseline first
    assert items["A4_ENFORCE_WRAPPING"]["status"] == "blocked"  # needs keys enrolled first
    assert items["A1_TRANSPORT_BASELINE"]["rank"] < items["A6_HYBRID_TLS"]["rank"]
    mosca = {m["threat_years_scenario"]: m for m in items["A6_HYBRID_TLS"]["mosca_scenarios"]}
    assert mosca[10]["exposed"] is True and mosca[20]["exposed"] is False
    assert items["A1_TRANSPORT_BASELINE"]["open_finding_ids"]
    assert any("never silently downgraded" in inv for inv in roadmap["invariants"])


def test_roadmap_endpoint_is_tenant_scoped(env: dict[str, object]) -> None:
    client: TestClient = env["client"]  # type: ignore[assignment]
    resp = client.get("/api/v1/risk/roadmap?include_ml=false", headers=_token(client, tenant="tenant-b", role="viewer"))
    assert resp.status_code == 200
    assert resp.json()["coverage"]["assets"] == 0
