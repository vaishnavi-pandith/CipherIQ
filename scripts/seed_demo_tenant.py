#!/usr/bin/env python3
"""Generate realistic multi-topology cyber-range PCAPs and populate tenant-a via live APIs.

Run with:
    backend/.venv/bin/python scripts/seed_demo_tenant.py
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
CAPTURES_DIR = REPO_ROOT / "cyber-range" / "captures"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml_training.synthetic_range import RunSpec, build_run  # noqa: E402

API_BASE = "http://127.0.0.1:8000"
ALICE_BRIDGE = "http://127.0.0.1:8101"
BOB_BRIDGE = "http://127.0.0.1:8102"
TENANT_SLUG = "tenant-a"
SCOPE_ID = "5c0be000-0000-4000-8000-000000000001"
FRONTEND_ORIGIN = "http://localhost:5173"

# 3 captures ingested automatically; 2 held back in cyber-range/captures/ for live demo uploads.
PCAP_PLAN: list[dict[str, Any]] = [
    {
        "filename": "demo_01_mx_primary_lan_pqc_downgrade.pcap",
        "spec": RunSpec("demo-mx-primary-lan", "demo", "lan-hybrid", 20261201, ("pqc_downgrade", "hndl_bulk_harvest")),
        "index": 10,
        "ingest": True,
    },
    {
        "filename": "demo_02_branch_wan_mitm_relay.pcap",
        "spec": RunSpec("demo-branch-wan", "demo", "wan-branch", 20261202, ("mitm_tls_relay",)),
        "index": 20,
        "ingest": True,
    },
    {
        "filename": "demo_03_legacy_gateway_tls12.pcap",
        "spec": RunSpec("demo-legacy-tls12", "demo", "legacy-tls12", 20261203, ("starttls_strip", "downgrade_probe_burst")),
        "index": 30,
        "ingest": True,
    },
    {
        "filename": "demo_live_04_hndl_bulk_harvest.pcap",
        "spec": RunSpec("demo-live-hndl", "demo", "lan-classical", 20261204, ("hndl_bulk_harvest", "starttls_strip")),
        "index": 40,
        "ingest": False,
    },
    {
        "filename": "demo_live_05_clean_hybrid_pqc.pcap",
        "spec": RunSpec("demo-live-clean-pqc", "demo", "lan-hybrid", 20261205, ()),
        "index": 50,
        "ingest": False,
    },
]

DEMO_IDENTITIES = [
    ("ciso@cipheriq.test", False),
    ("finance-ops@cipheriq.test", False),
    ("legal-archive@cipheriq.test", False),
    ("contractor-revoked@cipheriq.test", True),
]

DEMO_POLICIES = [
    {
        "name": "Enterprise Outbound PQC Mandate",
        "subject": "mail.outbound",
        "conditions": {
            "effect": "allow",
            "required_profile": "HYBRID_PQC_V1",
            "allow_legacy_fallback": False,
            "min_tls_version": "1.3",
        },
    },
    {
        "name": "External MX TLS 1.3 + STARTTLS Baseline",
        "subject": "mail.transport",
        "conditions": {
            "effect": "allow",
            "min_tls_version": "1.3",
            "require_starttls": True,
            "allow_legacy_fallback": False,
        },
    },
]

DEMO_EMAILS = [
    {
        "to": ["bob@cipheriq.test"],
        "subject": "Q4 Board Acquisition Memo — Confidential",
        "body_text": (
            "Bob — Attached are the final valuation terms for the Q4 acquisition. "
            "Please review under HYBRID_PQC_V1 encryption only and confirm before Friday 17:00 UTC."
        ),
        "classification": "confidential",
    },
    {
        "to": ["bob@cipheriq.test"],
        "subject": "Treasury Wire Sign-Off — Project Helios",
        "body_text": (
            "Hi Bob, Finance Operations has completed counterparty verification for Project Helios. "
            "Please reply via CipherIQ Secure Mail with your approval reference."
        ),
        "classification": "confidential",
    },
]


def issue_token(client: httpx.Client, role: str) -> dict[str, str]:
    resp = client.post(
        f"{API_BASE}/api/v1/auth/dev-token",
        json={"tenant_slug": TENANT_SLUG, "role": role},
    )
    resp.raise_for_status()
    tok = resp.json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def poll_job(client: httpx.Client, headers: dict[str, str], job_id: str, timeout_s: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"{API_BASE}/api/v1/jobs/{job_id}", headers=headers)
        resp.raise_for_status()
        data = resp.json()
        if data["status"] in {"completed", "failed"}:
            return data
        time.sleep(0.5)
    raise TimeoutError(f"Job {job_id} did not finish within {timeout_s}s")


def generate_pcaps() -> list[tuple[dict[str, Any], Path, bytes]]:
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    generated: list[tuple[dict[str, Any], Path, bytes]] = []
    for item in PCAP_PLAN:
        out_path = CAPTURES_DIR / item["filename"]
        run = build_run(item["spec"], index=item["index"])
        out_path.write_bytes(run.pcap)
        mode = "INGEST" if item["ingest"] else "DEMO_UPLOAD_READY"
        print(f"[pcap] {mode:17s} {out_path.relative_to(REPO_ROOT)} ({len(run.pcap):,} bytes, {run.sessions} sessions)")
        generated.append((item, out_path, run.pcap))
    return generated


def ingest_pcaps(client: httpx.Client, headers: dict[str, str], pcaps: list[tuple[dict[str, Any], Path, bytes]]) -> None:
    for item, path, data in pcaps:
        if not item["ingest"]:
            continue
        resp = client.post(
            f"{API_BASE}/api/v1/captures",
            headers={**headers, "Idempotency-Key": f"seed-capture-{item['filename']}"},
            data={"scope_id": SCOPE_ID},
            files={"file": (item["filename"], data, "application/vnd.tcpdump.pcap")},
        )
        if resp.status_code not in (200, 202):
            raise RuntimeError(f"Capture upload failed for {path.name}: {resp.status_code} {resp.text}")
        accepted = resp.json()
        job = poll_job(client, headers, accepted["job_id"], timeout_s=90.0)
        print(f"[ingest] {path.name} -> capture={accepted['capture_id']} job={job['status']}")


def _deterministic_bundle(email: str) -> dict[str, str]:
    seed = email.encode("utf-8")
    return {
        "ed25519_pk": base64.b64encode(hashlib.sha256(seed + b":ed25519").digest()).decode("ascii"),
        "x25519_pk": base64.b64encode(hashlib.sha256(seed + b":x25519").digest()).decode("ascii"),
        "ml_dsa_65_pk": base64.b64encode(hashlib.sha512(seed + b":mldsa65").digest()).decode("ascii"),
    }


def seed_identities(client: httpx.Client, ep_headers: dict[str, str], admin_headers: dict[str, str]) -> None:
    for email, should_revoke in DEMO_IDENTITIES:
        bundle = _deterministic_bundle(email)
        fp = hashlib.sha256(json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        pop = "sha256:" + hashlib.sha256(f"cipheriq-pop-v1:{email}:HYBRID_PQC_V1:{fp}".encode("utf-8")).hexdigest()
        resp = client.post(
            f"{API_BASE}/api/v1/identities",
            headers={**ep_headers, "Idempotency-Key": f"seed-id-{email}"},
            json={
                "email": email,
                "profile": "HYBRID_PQC_V1",
                "public_bundle": bundle,
                "proof_of_possession": pop,
            },
        )
        if resp.status_code == 201:
            created = resp.json()
            print(f"[identity] enrolled {email} ({created['id']})")
            if should_revoke:
                rev = client.post(
                    f"{API_BASE}/api/v1/identities/{created['id']}/revoke",
                    headers=admin_headers,
                    json={
                        "key_id": created["id"],
                        "reason": "Departed contractor endpoint revoked",
                        "expected_version": 1,
                    },
                )
                print(f"[identity] revoked {email} -> {rev.status_code}")
        elif resp.status_code == 409:
            print(f"[identity] already exists: {email}")
        else:
            raise RuntimeError(f"Identity enrollment failed for {email}: {resp.status_code} {resp.text}")


def seed_policies(client: httpx.Client, admin_headers: dict[str, str]) -> None:
    resp = client.get(f"{API_BASE}/api/v1/policies", headers=admin_headers, params={"limit": 100})
    resp.raise_for_status()
    existing_names = {p["name"] for p in resp.json().get("items", [])}
    for pol in DEMO_POLICIES:
        if pol["name"] in existing_names:
            print(f"[policy] already present: {pol['name']}")
            continue
        draft = client.post(
            f"{API_BASE}/api/v1/policies",
            headers={**admin_headers, "Idempotency-Key": f"seed-pol-{hashlib.sha256(pol['name'].encode()).hexdigest()[:12]}"},
            json=pol,
        )
        draft.raise_for_status()
        pid = draft.json()["id"]
        act = client.post(
            f"{API_BASE}/api/v1/policies/{pid}/activate",
            headers=admin_headers,
            json={"expected_version": 1},
        )
        act.raise_for_status()
        print(f"[policy] activated {pol['name']} ({pid})")


def seed_agent_and_verification(
    client: httpx.Client, analyst_headers: dict[str, str], operator_headers: dict[str, str]
) -> None:
    assets_resp = client.get(f"{API_BASE}/api/v1/assets", headers=analyst_headers, params={"limit": 20})
    assets_resp.raise_for_status()
    asset_ids = [a["id"] for a in assets_resp.json().get("items", [])[:3]]
    if asset_ids:
        run_resp = client.post(
            f"{API_BASE}/api/v1/agents/runs",
            headers={**analyst_headers, "Idempotency-Key": "seed-demo-enterprise-run-1"},
            json={
                "scope_id": SCOPE_ID,
                "target_asset_ids": asset_ids,
                "objective": (
                    "Investigate legacy TLS 1.2 gateway and PQC downgrade exposure across enterprise "
                    "mail assets and propose a human-approved remediation plan"
                ),
            },
        )
        run_resp.raise_for_status()
        run_id = run_resp.json()["run_id"]
        deadline = time.monotonic() + 60.0
        status = "queued"
        while time.monotonic() < deadline:
            detail = client.get(f"{API_BASE}/api/v1/agents/runs/{run_id}", headers=analyst_headers)
            detail.raise_for_status()
            status = detail.json()["status"]
            if status not in {"queued", "running"}:
                break
            time.sleep(0.75)
        print(f"[agent] run={run_id} status={status}")

    ver_list = client.get(f"{API_BASE}/api/v1/verification", headers=operator_headers)
    ver_list.raise_for_status()
    if ver_list.json().get("total", 0) == 0:
        plans = client.get(f"{API_BASE}/api/v1/remediation/plans", headers=operator_headers).json().get("items", [])
        action_id = next((p.get("latest_action_id") for p in plans if p.get("latest_action_id")), None)
        if action_id:
            vresp = client.post(
                f"{API_BASE}/api/v1/verification",
                headers={**operator_headers, "Idempotency-Key": f"seed-verify-{action_id}"},
                json={"action_id": action_id},
            )
            if vresp.status_code == 202:
                job = poll_job(client, operator_headers, vresp.json()["job_id"], timeout_s=45.0)
                print(f"[verify] action={action_id} job={job['status']}")
        else:
            print("[verify] skipped (no executed action_id found)")
    else:
        print(f"[verify] already present ({ver_list.json()['total']} records)")


def seed_emails(client: httpx.Client) -> None:
    try:
        bob_sess = client.post(
            f"{BOB_BRIDGE}/bridge/v1/session",
            headers={"Origin": FRONTEND_ORIGIN},
            json={},
        )
        bob_sess.raise_for_status()
        bob_tok = bob_sess.json()["session_token"]
        inbox = client.get(
            f"{BOB_BRIDGE}/bridge/v1/inbox",
            headers={"Origin": FRONTEND_ORIGIN, "X-CipherIQ-Bridge-Session": bob_tok},
        )
        inbox.raise_for_status()
        existing_subjects = {m.get("subject") for m in inbox.json().get("items", [])}

        alice_sess = client.post(
            f"{ALICE_BRIDGE}/bridge/v1/session",
            headers={"Origin": FRONTEND_ORIGIN},
            json={},
        )
        alice_sess.raise_for_status()
        alice_tok = alice_sess.json()["session_token"]

        for msg in DEMO_EMAILS:
            if msg["subject"] in existing_subjects:
                print(f"[mail] already in Bob inbox: {msg['subject']}")
                continue
            sent = client.post(
                f"{ALICE_BRIDGE}/bridge/v1/messages",
                headers={"Origin": FRONTEND_ORIGIN, "X-CipherIQ-Bridge-Session": alice_tok},
                json=msg,
            )
            sent.raise_for_status()
            res = sent.json()
            print(f"[mail] sent '{msg['subject']}' -> state={res.get('state')}")
    except Exception as exc:
        print(f"[mail] warning: skipped live mail seed ({exc})")


def seed_report(client: httpx.Client, auditor_headers: dict[str, str], poll_headers: dict[str, str]) -> None:
    resp = client.post(
        f"{API_BASE}/api/v1/reports",
        headers={**auditor_headers, "Idempotency-Key": "seed-demo-report-q4"},
        json={
            "scope_id": SCOPE_ID,
            "format": "json",
            "snapshot_label": "Enterprise Tenant Q4 PQC Posture Baseline",
        },
    )
    resp.raise_for_status()
    accepted = resp.json()
    job = poll_job(client, poll_headers, accepted["job_id"], timeout_s=45.0)
    print(f"[report] {accepted['report_id']} job={job['status']}")


def print_summary(client: httpx.Client, analyst_headers: dict[str, str], auditor_headers: dict[str, str]) -> None:
    print("\n=== Populated Tenant Summary (tenant-a) ===")
    for label, path, hdrs in [
        ("Captures", "/api/v1/captures", analyst_headers),
        ("Assets", "/api/v1/assets", analyst_headers),
        ("Findings", "/api/v1/findings", analyst_headers),
        ("Identities", "/api/v1/identities", analyst_headers),
        ("Policies", "/api/v1/policies", analyst_headers),
        ("Agent Runs", "/api/v1/agents/runs", analyst_headers),
        ("Remediation Plans", "/api/v1/remediation/plans", analyst_headers),
        ("Verifications", "/api/v1/verification", analyst_headers),
        ("Reports", "/api/v1/reports", auditor_headers),
    ]:
        data = client.get(f"{API_BASE}{path}", headers=hdrs).json()
        print(f"  {label:18s}: total={data.get('total', len(data.get('items', [])))}")

    ml = client.get(f"{API_BASE}/api/v1/ml/anomalies", headers=analyst_headers, params={"limit": 500}).json()
    counts: dict[str, int] = {}
    for item in ml.get("items", []):
        v = str(item.get("verdict", "unknown"))
        counts[v] = counts.get(v, 0) + 1
    print(f"  ML Sessions       : {len(ml.get('items', []))} -> {counts}")

    print("\n=== Extra Live-Upload Demo PCAPs (not pre-ingested) ===")
    for item in PCAP_PLAN:
        if not item["ingest"]:
            print(f"  cyber-range/captures/{item['filename']}")


def main() -> None:
    pcaps = generate_pcaps()
    with httpx.Client(timeout=30.0, trust_env=False) as client:
        analyst_h = issue_token(client, "analyst")
        operator_h = issue_token(client, "operator")
        auditor_h = issue_token(client, "auditor")
        admin_h = issue_token(client, "admin")
        endpoint_h = issue_token(client, "endpoint")

        ingest_pcaps(client, analyst_h, pcaps)
        seed_identities(client, endpoint_h, admin_h)
        seed_policies(client, admin_h)
        seed_agent_and_verification(client, analyst_h, operator_h)
        seed_emails(client)
        seed_report(client, auditor_h, analyst_h)
        print_summary(client, analyst_h, auditor_h)


if __name__ == "__main__":
    main()
