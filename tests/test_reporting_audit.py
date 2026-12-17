"""Dev 3 Sprint 3 tests: reporting consistency, redaction, HTML escaping, PDF SSRF block, RBAC & integrity."""

from collections.abc import Generator
import hashlib
import json
from pathlib import Path
import sys
import types
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.auth.rbac import TENANT_A_ID, TENANT_B_ID  # noqa: E402
from app.core.database import get_db, get_session_factory  # noqa: E402
from app.core.object_store import LocalObjectStore  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base  # noqa: E402
from app.models.tables import Asset, AuditLog, Capture, Finding, NetworkSession, Organization  # noqa: E402
from app.reporting.renderers import blocked_url_fetcher, render_pdf  # noqa: E402
from app.reporting.service import get_object_store  # noqa: E402


@pytest.fixture()
def reporting_env(tmp_path: Path) -> Generator[dict[str, object], None, None]:
    db_path = tmp_path / "reporting_test.db"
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

    with session_local() as db:
        db.add(Organization(id=TENANT_A_ID, slug="tenant-a", name="Tenant A Org"))
        db.add(Organization(id=TENANT_B_ID, slug="tenant-b", name="Tenant B Org"))
        db.commit()

    yield {
        "client": TestClient(app),
        "session_local": session_local,
        "object_store": object_store,
    }

    app.dependency_overrides.clear()
    engine.dispose()


def _token(client: TestClient, tenant_slug: str = "tenant-a", role: str = "auditor") -> str:
    resp = client.post("/api/v1/auth/dev-token", json={"tenant_slug": tenant_slug, "role": role})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def _seed_tenant_a_evidence(
    session_local: sessionmaker[Session],
    *,
    scope_id: UUID,
    hostname: str = "mx1.lab.cipheriq.test",
) -> None:
    asset_id = uuid4()
    cap_id = uuid4()
    sess_id = uuid4()
    find_id = uuid4()
    with session_local() as db:
        db.add(
            Asset(
                id=asset_id,
                tenant_id=TENANT_A_ID,
                kind="mail_server",
                hostname=hostname,
                criticality="high",
                confidentiality_years=10,
                extra_metadata={"private_key": "SUPER-SECRET-KEY", "env": "lab"},
            )
        )
        db.add(
            Capture(
                id=cap_id,
                tenant_id=TENANT_A_ID,
                scope_id=scope_id,
                filename="s01_tls13_classical.pcap",
                object_key=f"{TENANT_A_ID}/captures/s01.pcap",
                sha256="a" * 64,
                size_bytes=1306,
                status="parsed",
                visibility="partial",
            )
        )
        db.add(
            NetworkSession(
                id=sess_id,
                tenant_id=TENANT_A_ID,
                capture_id=cap_id,
                asset_id=asset_id,
                stream_id="172.28.0.10:51001-172.28.0.20:587",
                src_ip="172.28.0.10",
                dst_ip="172.28.0.20",
                dst_port=587,
                protocol="SMTP+STARTTLS",
                visibility="partial",
                tls_fields={
                    "tls_version": "TLSv1.3",
                    "cipher_suite": "TLS_AES_256_GCM_SHA384",
                    "negotiated_group": "x25519",
                    "plaintext_mail_observed": False,
                    "unknown_fields": ["server_certificate"],
                    "unknown_reason": "Passive TLS 1.3 capture hides certificate",
                },
            )
        )
        db.add(
            Finding(
                id=find_id,
                tenant_id=TENANT_A_ID,
                asset_id=asset_id,
                session_id=sess_id,
                rule_id="KEX_CLASSICAL",
                rule_version="1.0.0",
                category="quantum_exposure",
                severity="medium",
                status="open",
                confidence=1.0,
                visibility="verified",
                evidence_ids=[f"capture:{cap_id}"],
                recommendation_ids=["REC-ENABLE-HYBRID-PQC"],
                details={"body": "DO-NOT-LEAK-EMAIL-BODY", "chain_of_thought": "DO-NOT-LEAK-COT"},
            )
        )
        db.add(
            AuditLog(
                tenant_id=TENANT_A_ID,
                actor_id="analyst@tenant-a.local",
                action="capture.uploaded",
                resource=f"capture:{cap_id}",
                outcome="accepted",
                correlation_id="corr-seed-01",
                details={"password": "LEAKED_PASSWORD", "mail_body": "TOP_SECRET_MAIL", "safe": "ok"},
            )
        )
        db.commit()


def test_cross_format_consistency_and_redaction(reporting_env: dict[str, object]) -> None:
    client: TestClient = reporting_env["client"]  # type: ignore[assignment]
    session_local: sessionmaker[Session] = reporting_env["session_local"]  # type: ignore[assignment]
    scope_id = uuid4()
    _seed_tenant_a_evidence(session_local, scope_id=scope_id)

    tok = _token(client, "tenant-a", "auditor")
    headers = {"Authorization": f"Bearer {tok}"}

    created: dict[str, dict[str, object]] = {}
    for fmt in ("json", "html", "pdf"):
        resp = client.post(
            "/api/v1/reports",
            headers={**headers, "Idempotency-Key": f"idem-{fmt}"},
            json={"scope_id": str(scope_id), "format": fmt, "snapshot_label": f"Check {fmt}"},
        )
        assert resp.status_code == 202, resp.text
        rep_id = resp.json()["report_id"]
        detail = client.get(f"/api/v1/reports/{rep_id}", headers=headers)
        assert detail.status_code == 200
        body = detail.json()
        assert body["status"] == "completed"
        assert len(body["evidence_manifest"]) >= 1
        created[fmt] = body

    # Download & verify SHA-256 + content across all three formats
    json_dl = client.get(f"/api/v1/reports/{created['json']['id']}/download", headers=headers)
    html_dl = client.get(f"/api/v1/reports/{created['html']['id']}/download", headers=headers)
    pdf_dl = client.get(f"/api/v1/reports/{created['pdf']['id']}/download", headers=headers)

    assert json_dl.status_code == 200
    assert html_dl.status_code == 200
    assert pdf_dl.status_code == 200
    assert hashlib.sha256(json_dl.content).hexdigest() == created["json"]["object_sha256"]
    assert hashlib.sha256(html_dl.content).hexdigest() == created["html"]["object_sha256"]
    assert hashlib.sha256(pdf_dl.content).hexdigest() == created["pdf"]["object_sha256"]
    assert pdf_dl.content.startswith(b"%PDF-")

    parsed_json = json.loads(json_dl.text)
    assert len(parsed_json["findings"]) == 1
    assert parsed_json["findings"][0]["rule_id"] == "KEX_CLASSICAL"
    assert len(parsed_json["residual_risks"]) == 1
    assert len(parsed_json["evidence_manifest"]) == len(created["html"]["evidence_manifest"])

    # Strict redaction check across JSON, HTML, PDF and /audit
    for secret in ("SUPER-SECRET-KEY", "DO-NOT-LEAK-EMAIL-BODY", "DO-NOT-LEAK-COT", "LEAKED_PASSWORD", "TOP_SECRET_MAIL"):
        assert secret not in json_dl.text
        assert secret not in html_dl.text
        assert secret.encode("utf-8") not in pdf_dl.content

    audit_resp = client.get("/api/v1/audit", headers=headers)
    assert audit_resp.status_code == 200
    audit_text = audit_resp.text
    assert "LEAKED_PASSWORD" not in audit_text
    assert "TOP_SECRET_MAIL" not in audit_text
    assert "[REDACTED]" in audit_text


def test_html_escaping_prevents_xss(reporting_env: dict[str, object]) -> None:
    client: TestClient = reporting_env["client"]  # type: ignore[assignment]
    session_local: sessionmaker[Session] = reporting_env["session_local"]  # type: ignore[assignment]
    scope_id = uuid4()
    _seed_tenant_a_evidence(
        session_local,
        scope_id=scope_id,
        hostname='mx1.<script>alert("xss")</script>.test',
    )

    tok = _token(client, "tenant-a", "auditor")
    headers = {"Authorization": f"Bearer {tok}"}
    malicious_label = '<img src=x onerror="alert(1)">'
    resp = client.post(
        "/api/v1/reports",
        headers=headers,
        json={"scope_id": str(scope_id), "format": "html", "snapshot_label": malicious_label},
    )
    assert resp.status_code == 202
    rep_id = resp.json()["report_id"]
    dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=headers)
    assert dl.status_code == 200
    assert '<script>alert("xss")</script>' not in dl.text
    assert '<img src=x onerror="alert(1)">' not in dl.text
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in dl.text


def test_pdf_blocks_external_url_fetch_and_wires_weasyprint(monkeypatch: pytest.MonkeyPatch) -> None:
    for blocked_url in ("https://evil.example/ssrf", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd"):
        with pytest.raises(ValueError, match="External URL fetching is disabled"):
            blocked_url_fetcher(blocked_url)

    captured_kwargs: dict[str, object] = {}

    class _FakeHTML:
        def __init__(self, **kwargs: object) -> None:
            captured_kwargs.update(kwargs)

        def write_pdf(self) -> bytes:
            return b"%PDF-1.7\n%weasyprint-mock\n%%EOF\n"

    fake_module = types.SimpleNamespace(HTML=_FakeHTML)
    monkeypatch.setitem(sys.modules, "weasyprint", fake_module)
    pdf_bytes, renderer = render_pdf({"title": "test"}, b"<html><body>hi</body></html>")
    assert renderer == "weasyprint"
    assert pdf_bytes.startswith(b"%PDF-1.7")
    assert captured_kwargs["url_fetcher"] is blocked_url_fetcher
    assert captured_kwargs["base_url"] is None


def test_missing_evidence_preserves_unknown_posture(reporting_env: dict[str, object]) -> None:
    client: TestClient = reporting_env["client"]  # type: ignore[assignment]
    tok = _token(client, "tenant-a", "auditor")
    headers = {"Authorization": f"Bearer {tok}"}
    scope_id = uuid4()

    resp = client.post("/api/v1/reports", headers=headers, json={"scope_id": str(scope_id), "format": "json"})
    assert resp.status_code == 202
    rep_id = resp.json()["report_id"]
    dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=headers)
    assert dl.status_code == 200
    snap = json.loads(dl.text)
    assert snap["posture"]["after"]["overall_status"] == "unknown"
    assert snap["posture"]["after"]["coverage_ratio"] == 0.0


def test_rbac_cross_tenant_isolation_idempotency_and_tamper_detection(reporting_env: dict[str, object]) -> None:
    client: TestClient = reporting_env["client"]  # type: ignore[assignment]
    object_store: LocalObjectStore = reporting_env["object_store"]  # type: ignore[assignment]

    for denied_role in ("viewer", "analyst", "operator", "approver"):
        tok = _token(client, "tenant-a", denied_role)
        r = client.get("/api/v1/reports", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "POLICY_DENIED"
        a = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {tok}"})
        assert a.status_code == 403

    tok_a = _token(client, "tenant-a", "auditor")
    tok_b = _token(client, "tenant-b", "auditor")
    scope_id = uuid4()

    # Idempotency: identical replay vs conflicting reuse (409)
    first = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {tok_a}", "Idempotency-Key": "same-key"},
        json={"scope_id": str(scope_id), "format": "json", "snapshot_label": "v1"},
    )
    assert first.status_code == 202
    second = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {tok_a}", "Idempotency-Key": "same-key"},
        json={"scope_id": str(scope_id), "format": "json", "snapshot_label": "v1"},
    )
    assert second.status_code == 202
    assert second.json()["report_id"] == first.json()["report_id"]

    conflict = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {tok_a}", "Idempotency-Key": "same-key"},
        json={"scope_id": str(scope_id), "format": "pdf", "snapshot_label": "v1"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"

    rep_id = first.json()["report_id"]
    # Cross-tenant auditor sees 404 on tenant-a report and 0 tenant-a audit rows
    cross = client.get(f"/api/v1/reports/{rep_id}", headers={"Authorization": f"Bearer {tok_b}"})
    assert cross.status_code == 404
    audit_b = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {tok_b}"})
    assert audit_b.status_code == 200
    assert audit_b.json()["items"] == []

    # Tamper stored artifact on disk -> download fails closed (409)
    detail = client.get(f"/api/v1/reports/{rep_id}", headers={"Authorization": f"Bearer {tok_a}"}).json()
    artifact_path = object_store.root / detail["object_key"]
    artifact_path.write_bytes(b'{"tampered": true}')
    tampered_dl = client.get(f"/api/v1/reports/{rep_id}/download", headers={"Authorization": f"Bearer {tok_a}"})
    assert tampered_dl.status_code == 409
    assert tampered_dl.json()["error"]["code"] == "REPORT_INTEGRITY_FAILED"
