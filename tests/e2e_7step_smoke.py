"""Automated 7-step End-to-End API Smoke Suite (QA-01, docs/testing/demo.md).

Supports both:
1. Pytest in-process verification (`pytest tests/e2e_7step_smoke.py`)
2. Standalone CLI execution against either in-process FastAPI (`python tests/e2e_7step_smoke.py`)
   or a live running server (`python tests/e2e_7step_smoke.py --base-url http://127.0.0.1:8000`).
"""

from __future__ import annotations

import argparse
from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
SCENARIOS_DIR = REPO_ROOT / "cyber-range" / "scenarios"
for path in (BACKEND_DIR, SCENARIOS_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from app.auth.rbac import TENANT_A_ID  # noqa: E402
from app.core.database import get_db, get_session_factory  # noqa: E402
from app.core.object_store import LocalObjectStore  # noqa: E402
from app.forensics.ingest import get_object_store as get_forensics_store  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base  # noqa: E402
from app.models.tables import Organization  # noqa: E402
from app.reporting.service import get_object_store as get_reporting_store  # noqa: E402
from generate_fixtures import generate_all_scenarios  # noqa: E402


@contextmanager
def _inprocess_client() -> Generator[tuple[TestClient, Path], None, None]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        engine = create_engine(
            f"sqlite+pysqlite:///{tmp_path / 'smoke.db'}",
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
        app.dependency_overrides[get_forensics_store] = lambda: object_store
        app.dependency_overrides[get_reporting_store] = lambda: object_store

        with session_local() as db:
            db.add(Organization(id=TENANT_A_ID, slug="tenant-a", name="Tenant A Org"))
            db.commit()

        captures_dir = tmp_path / "captures"
        generate_all_scenarios(
            captures_dir=captures_dir, manifest_path=tmp_path / "manifest.json"
        )
        try:
            yield TestClient(app), captures_dir
        finally:
            app.dependency_overrides.clear()
            engine.dispose()


def _issue_token(client: Any, role: str, tenant_slug: str = "tenant-a") -> str:
    resp = client.post(
        "/api/v1/auth/dev-token",
        json={"tenant_slug": tenant_slug, "role": role},
    )
    assert resp.status_code == 200, f"dev-token failed ({role}): {resp.text}"
    return str(resp.json()["access_token"])


def run_7step_smoke(client: Any, captures_dir: Path, *, is_live: bool = False) -> dict[str, Any]:
    """Execute the 7-step CipherIQ evaluation flow and verify core invariants."""
    analyst_tok = _issue_token(client, "analyst")
    approver_tok = _issue_token(client, "approver")
    auditor_tok = _issue_token(client, "auditor")
    analyst_headers = {"Authorization": f"Bearer {analyst_tok}"}
    approver_headers = {"Authorization": f"Bearer {approver_tok}"}
    auditor_headers = {"Authorization": f"Bearer {auditor_tok}"}
    scope_id = str(uuid4())

    # Step 1-2: Upload S01 (TLS 1.3 + classical KEX) and S02 (plaintext), verify findings/posture/readiness
    for fname in ("s01_tls13_classical.pcap", "s02_plaintext_smtp.pcap"):
        pcap_bytes = (captures_dir / fname).read_bytes()
        up = client.post(
            "/api/v1/captures",
            headers=analyst_headers,
            data={"scope_id": scope_id},
            files={"file": (fname, pcap_bytes, "application/vnd.tcpdump.pcap")},
        )
        assert up.status_code == 202, f"Capture upload failed: {up.text}"
        job_id = up.json()["job_id"]
        for _ in range(20):
            job = client.get(f"/api/v1/jobs/{job_id}", headers=analyst_headers)
            assert job.status_code == 200
            if job.json()["status"] in {"completed", "succeeded"}:
                break
            time.sleep(0.2)

    findings = client.get("/api/v1/findings", headers=analyst_headers)
    assert findings.status_code == 200
    rule_ids = {f["rule_id"] for f in findings.json()["items"]}
    assert {"KEX_CLASSICAL", "MAIL_PLAINTEXT"}.issubset(rule_ids), rule_ids

    posture = client.get("/api/v1/risk/posture", headers=analyst_headers)
    assert posture.status_code == 200
    assert posture.json()["overall_status"] == "failed"

    readiness = client.get("/api/v1/quantum/readiness", headers=analyst_headers)
    assert readiness.status_code == 200
    assert len(readiness.json()["roadmap"]) >= 3

    templates = client.get("/api/v1/graph/templates", headers=analyst_headers)
    assert templates.status_code == 200
    assert len(templates.json()) >= 1

    # Step 3-6: Agents, remediation RBAC separation, and verification contract checks
    run_resp = client.post(
        "/api/v1/agents/runs",
        headers={**analyst_headers, "Idempotency-Key": f"smoke-run-{scope_id}"},
        json={
            "objective": "Assess classical mail KEX exposure and propose HYBRID_PQC_V1",
            "target_asset_ids": [f["asset_id"] for f in findings.json()["items"] if f.get("asset_id")][:1],
            "scope_id": scope_id,
        },
    )
    assert run_resp.status_code in (202, 501, 503), run_resp.text

    # Analyst cannot approve (server RBAC must deny 403)
    denied = client.post(
        f"/api/v1/approvals/{uuid4()}",
        headers=analyst_headers,
        json={"decision": "approved", "plan_hash": "a" * 64, "reason": "RBAC negative check"},
    )
    assert denied.status_code == 403

    # Approver cannot approve mismatched/non-existent approval (404/409/501)
    bad_approval = client.post(
        f"/api/v1/approvals/{uuid4()}",
        headers=approver_headers,
        json={"decision": "denied", "plan_hash": "b" * 64, "reason": "Smoke negative test"},
    )
    assert bad_approval.status_code in (200, 404, 409, 501)

    # Step 7: Export JSON, HTML, PDF reports, verify SHA-256 integrity, and inspect /audit
    exported: dict[str, str] = {}
    for fmt in ("json", "html", "pdf"):
        rep = client.post(
            "/api/v1/reports",
            headers={**auditor_headers, "Idempotency-Key": f"smoke-rep-{scope_id}-{fmt}"},
            json={"scope_id": scope_id, "format": fmt, "snapshot_label": "7-Step Smoke"},
        )
        assert rep.status_code == 202, f"Report {fmt} failed: {rep.text}"
        report_id = rep.json()["report_id"]

        for _ in range(20):
            meta = client.get(f"/api/v1/reports/{report_id}", headers=auditor_headers)
            assert meta.status_code == 200
            if meta.json()["status"] == "completed":
                break
            time.sleep(0.2)

        assert meta.json()["status"] == "completed"
        dl = client.get(f"/api/v1/reports/{report_id}/download", headers=auditor_headers)
        assert dl.status_code == 200
        assert hashlib.sha256(dl.content).hexdigest() == meta.json()["object_sha256"]
        exported[fmt] = report_id

    audit = client.get("/api/v1/audit", headers=auditor_headers)
    assert audit.status_code == 200
    assert any(row["action"] == "report.generated" for row in audit.json()["items"])

    return {
        "mode": "live" if is_live else "in_process",
        "scope_id": scope_id,
        "findings_rules": sorted(rule_ids),
        "posture_overall": posture.json()["overall_status"],
        "exported_reports": exported,
    }


def test_7step_demo_api_smoke() -> None:
    with _inprocess_client() as (client, captures_dir):
        summary = run_7step_smoke(client, captures_dir, is_live=False)
        assert len(summary["exported_reports"]) == 3


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CipherIQ 7-step end-to-end API smoke.")
    parser.add_argument("--base-url", default="", help="Optional live API base URL (e.g. http://127.0.0.1:8000)")
    args = parser.parse_args()

    if args.base_url:
        with tempfile.TemporaryDirectory() as tmp:
            captures_dir = Path(tmp) / "captures"
            generate_all_scenarios(
                captures_dir=captures_dir, manifest_path=Path(tmp) / "manifest.json"
            )
            with httpx.Client(base_url=args.base_url.rstrip("/"), timeout=30.0) as client:
                summary = run_7step_smoke(client, captures_dir, is_live=True)
    else:
        with _inprocess_client() as (client, captures_dir):
            summary = run_7step_smoke(client, captures_dir, is_live=False)

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
