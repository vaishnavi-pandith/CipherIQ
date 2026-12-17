"""Dev 1 Sprint 1 tests: S01-S05 forensics, 9 TLS rules, 5-dimension risk, and tenant isolation."""

from collections.abc import Generator
import json
from pathlib import Path
import sys
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import get_db, get_session_factory
from app.core.object_store import LocalObjectStore
from app.forensics.ingest import get_object_store
from app.main import app
from app.models import Base, OutboxEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "cyber-range" / "scenarios"))
from generate_fixtures import generate_all_scenarios  # noqa: E402


@pytest.fixture()
def isolated_env(tmp_path: Path) -> Generator[dict[str, object], None, None]:
    db_path = tmp_path / "sprint1_test.db"
    engine = create_engine(
        f"sqlite+pysqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    object_store = LocalObjectStore(tmp_path / "objectstore")

    def override_get_db() -> Generator[Session, None, None]:
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: session_local
    app.dependency_overrides[get_object_store] = lambda: object_store

    captures_dir = tmp_path / "captures"
    manifest_path = tmp_path / "sprint1_manifest.json"
    manifest = generate_all_scenarios(captures_dir=captures_dir, manifest_path=manifest_path)

    yield {
        "client": TestClient(app),
        "session_local": session_local,
        "captures_dir": captures_dir,
        "manifest": manifest,
    }

    app.dependency_overrides.clear()
    engine.dispose()


def _dev_token(client: TestClient, tenant_slug: str = "tenant-a", role: str = "analyst") -> str:
    resp = client.post(
        "/api/v1/auth/dev-token",
        json={"tenant_slug": tenant_slug, "role": role},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def _upload_scenario(
    client: TestClient,
    token: str,
    captures_dir: Path,
    filename: str,
    scope_id: str,
    idempotency_key: str | None = None,
) -> dict[str, object]:
    headers = {"Authorization": f"Bearer {token}"}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    pcap_bytes = (captures_dir / filename).read_bytes()
    resp = client.post(
        "/api/v1/captures",
        headers=headers,
        data={"scope_id": scope_id},
        files={"file": (filename, pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 202, resp.text
    return resp.json()


def test_s01_tls13_passes_transport_flags_classical_kex_and_unknown_cert(
    isolated_env: dict[str, object],
) -> None:
    client: TestClient = isolated_env["client"]  # type: ignore[assignment]
    captures_dir: Path = isolated_env["captures_dir"]  # type: ignore[assignment]
    token = _dev_token(client, "tenant-a", "analyst")
    scope_id = str(uuid4())

    up = _upload_scenario(client, token, captures_dir, "s01_tls13_classical.pcap", scope_id)
    job = client.get(
        f"/api/v1/jobs/{up['job_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert job.status_code == 200
    assert job.json()["status"] == "completed"
    assert job.json()["progress"] == 100

    sessions = client.get(
        f"/api/v1/sessions?capture_id={up['capture_id']}",
        headers={"Authorization": f"Bearer {token}"},
    ).json()["items"]
    assert len(sessions) == 1
    assert sessions[0]["protocol"] == "SMTP+STARTTLS"
    assert sessions[0]["visibility"] == "partial"

    detail = client.get(
        f"/api/v1/sessions/{sessions[0]['id']}",
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    assert detail["tls_fields"]["tls_version"] == "TLSv1.3"
    assert detail["tls_fields"]["negotiated_group"] == "x25519"
    assert detail["tls_fields"]["cert_status"] == "unknown"
    assert "server_certificate" in detail["tls_fields"]["unknown_fields"]

    findings = client.get(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {token}"},
    ).json()["items"]
    rule_ids = {f["rule_id"] for f in findings}
    assert rule_ids == {"KEX_CLASSICAL", "OBSERVABILITY_GAP"}

    posture = client.get(
        "/api/v1/risk/posture",
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    dims = {d["dimension"]: d for d in posture["dimensions"]}
    # TLS 1.3 passes transport while classical KEX lowers quantum resistance & cert stays unknown
    assert dims["transport_security"]["score"] == 100.0
    assert dims["message_quantum_resistance"]["score"] == 0.0
    assert dims["identity_assurance"]["score"] is None
    assert dims["identity_assurance"]["status"] == "unknown"
    assert posture["overall_status"] == "partial"
    assert posture["critical_overrides"] == []

    readiness = client.get(
        "/api/v1/quantum/readiness",
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    assert readiness["hndl_exposure_status"] == "high"
    assert "x25519" in readiness["dependencies"]


@pytest.mark.parametrize(
    ("filename", "expected_rules", "expected_override_prefix"),
    [
        ("s02_plaintext_smtp.pcap", {"MAIL_PLAINTEXT", "UPGRADE_MISSING"}, "MAIL_PLAINTEXT"),
        (
            "s03_deprecated_tls10.pcap",
            {"TLS_DEPRECATED", "TLS_WEAK_CIPHER", "KEX_NO_FS", "KEX_CLASSICAL"},
            "TLS_DEPRECATED",
        ),
        ("s04_missing_starttls.pcap", {"UPGRADE_MISSING", "MAIL_PLAINTEXT"}, "MAIL_PLAINTEXT"),
        ("s05_untrusted_cert.pcap", {"CERT_INVALID", "KEX_CLASSICAL"}, "CERT_INVALID"),
    ],
)
def test_s02_through_s05_rules_and_critical_overrides(
    isolated_env: dict[str, object],
    filename: str,
    expected_rules: set[str],
    expected_override_prefix: str,
) -> None:
    client: TestClient = isolated_env["client"]  # type: ignore[assignment]
    captures_dir: Path = isolated_env["captures_dir"]  # type: ignore[assignment]
    token = _dev_token(client, "tenant-a", "analyst")

    _upload_scenario(client, token, captures_dir, filename, str(uuid4()))

    findings = client.get(
        "/api/v1/findings",
        headers={"Authorization": f"Bearer {token}"},
    ).json()["items"]
    assert expected_rules.issubset({f["rule_id"] for f in findings})
    # Ensure raw mail body text is never exposed
    serialized = json.dumps(findings)
    assert "Sensitive synthetic secret body" not in serialized

    posture = client.get(
        "/api/v1/risk/posture",
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    assert posture["overall_status"] == "failed"
    assert any(ov.startswith(expected_override_prefix) for ov in posture["critical_overrides"])


def test_validation_idempotency_tenant_isolation_and_outbox(
    isolated_env: dict[str, object],
) -> None:
    client: TestClient = isolated_env["client"]  # type: ignore[assignment]
    captures_dir: Path = isolated_env["captures_dir"]  # type: ignore[assignment]
    session_local = isolated_env["session_local"]
    token_a = _dev_token(client, "tenant-a", "analyst")
    token_b = _dev_token(client, "tenant-b", "analyst")
    scope_id = str(uuid4())

    # 1. Malformed capture rejected with 400
    bad_resp = client.post(
        "/api/v1/captures",
        headers={"Authorization": f"Bearer {token_a}"},
        data={"scope_id": scope_id},
        files={"file": ("not_a_pcap.txt", b"not-a-pcap-file-at-all-00000000", "text/plain")},
    )
    assert bad_resp.status_code == 400
    assert bad_resp.json()["error"]["code"] == "INVALID_CAPTURE_FORMAT"

    # 2. Idempotent upload returns exact same capture_id and sha256
    first = _upload_scenario(
        client, token_a, captures_dir, "s01_tls13_classical.pcap", scope_id, idempotency_key="idem-1"
    )
    second = _upload_scenario(
        client, token_a, captures_dir, "s01_tls13_classical.pcap", scope_id, idempotency_key="idem-1"
    )
    assert first["capture_id"] == second["capture_id"]
    assert first["sha256"] == second["sha256"]

    # 3. Cross-tenant isolation: tenant-b cannot read tenant-a's capture or sessions
    cap_b = client.get(
        f"/api/v1/captures/{first['capture_id']}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert cap_b.status_code == 404
    sess_b = client.get(
        "/api/v1/sessions",
        headers={"Authorization": f"Bearer {token_b}"},
    ).json()
    assert sess_b["items"] == []

    # 4. Transactional outbox contains expected events for Dev 2 Neo4j projector
    with session_local() as db:  # type: ignore[operator]
        event_types = {e.event_type for e in db.query(OutboxEvent).all()}
    assert {
        "capture.accepted",
        "session.observed",
        "finding.created",
        "capture.parsed",
        "risk.assessed",
    }.issubset(event_types)
