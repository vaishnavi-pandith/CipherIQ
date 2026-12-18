# CipherIQ — Sprint 4 Final Evaluation & Release Readiness Report

> **Date:** 2026-12-18
> **Branch:** `main`
> **Stack:** 8 live Docker services (`postgres`, `neo4j`, `backend`, `frontend`, `postfix`, `dovecot`, `endpoint-alice`, `endpoint-bob`)

---

## 1. Architecture & Live Deployment Summary

CipherIQ is a multi-tenant **Post-Quantum Cryptography (PQC) Risk, Forensics & Remediation Control Plane** built for enterprise email infrastructure, enforcing strict separation between the **Data Plane** (local endpoints holding private keys and decrypting mail) and the **Control Plane** (PostgreSQL, Neo4j GraphRAG, FastAPI, LangGraph 6-agent orchestration, React UI).

| Layer | Containers / Ports | Core Responsibility |
|---|---|---|
| **Console UI** | `cipheriq-frontend-1` (`127.0.0.1:5173`) | React + TypeScript + Tailwind (`LIVE MODE`, `VITE_USE_MOCKS=false`), Cytoscape GraphRAG, React Flow 6-agent graph, `/mail` loopback bridge |
| **Control Plane API** | `cipheriq-backend-1` (`127.0.0.1:8000`) | FastAPI multi-tenant RBAC, PCAP forensics, 9 deterministic TLS/SMTP rules, 5D risk & HNDL scorer, Isolation Forest ML engine, Policy & Approval Gate, Verification service, JSON/HTML/PDF reports |
| **Persistence & Graph** | `cipheriq-postgres-1` (`5432`), `cipheriq-neo4j-1` (`7474`, `7687`) | Tenant-scoped relational state + Transactional Outbox → Neo4j knowledge graph + vector/full-text indexes |
| **Mail Relay & Endpoints** | `postfix` (`2525`, `5870`), `dovecot` (`1143`, `1993`), `endpoint-alice` (`8101`), `endpoint-bob` (`8102`) | Real SMTP/IMAP relay storing `application/x-cipheriq-envelope` ciphertext only; local `liboqs 0.12.0` (`ML-KEM-768 + X25519 → HKDF-SHA256 → AES-256-GCM + ML-DSA-65`) + `/bridge/v1/*` |

---

## 2. Verified Test Matrix (Sprint 4 Runs)

All checks below were executed directly against the frozen Sprint 4 codebase:

| Suite | Command | Result | Scope Covered |
|---|---|---|---|
| **Backend + Security + QA + In-Process 7-Step Smoke** | `cd backend && .venv/bin/python -m pytest -q ../tests/test_reporting_audit.py ../tests/e2e_7step_smoke.py tests/test_dev1_forensics_risk.py tests/test_dev1_sprint3.py tests/test_dev2_sprint1.py tests/test_dev2_sprint2.py tests/test_sprint1_dev1_dev2_integration.py app/verification/test_verification.py app/verification/test_security.py` | **49 passed in 6.41s** | PCAP/TLS rules (`S01`–`S05`), ML anomaly (`iforest-v2`), active probe & roadmap, GraphRAG + Key Directory + Policy Engine, 6-agent workflow & WS, Approval `plan_hash` gate, Independent Verifier + `S12`/`S13` negative security, JSON/HTML/PDF reports & SHA-256 manifest |
| **Live 7-Step API Smoke** | `backend/.venv/bin/python tests/e2e_7step_smoke.py --base-url http://127.0.0.1:8000` | **Passed (`mode: "live"`)** | Live Postgres + Neo4j + FastAPI upload of `S01`/`S02`, 8 finding rule IDs, `posture_overall: "failed"`, RBAC negative checks, live JSON/HTML/PDF report download + SHA-256 check |
| **Endpoint Hybrid PQC (`liboqs 0.12.0`) & Mail Pipeline** | `docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml run --rm --no-deps -v "$PWD/endpoint:/app:ro" endpoint-alice pytest -q tests/ -o cache_dir=/tmp/pytest_cache --basetemp=/tmp/pytest_tmp` | **7 passed in 1.97s** | Real `ML-KEM-768` + `X25519` + `ML-DSA-65` KATs, canonical `application/x-cipheriq-envelope`, tamper/wrong-key/replay/downgrade rejection, BCC isolation, revoked recipient hold |
| **Frontend Typecheck, Unit, Accessibility & Live Build** | `cd frontend && npx tsc -b && npm test && VITE_USE_MOCKS=false npm run build && ! grep -rl "MOCK_NOT_IMPLEMENTED" dist/assets` | **20 files / 134 passed**; `tsc -b` & `vite build` (`3.01s`) clean; zero mock leaks | All UI pages, Zustand auth/tenant state, `vitest-axe` WCAG 2.1 AA checks, `/bridge/v1` client, production live bundle check |
| **OpenAPI Contract Sync** | `docker run --rm -v "$PWD/backend/app:/app/app:ro" cipheriq-backend python3 -c "import json; from app.main import app; print(json.dumps(app.openapi(), indent=2, sort_keys=True))" \| diff -u contracts/openapi.json -` | **0 differences** | Frozen [openapi.json](../../contracts/openapi.json) matches live FastAPI schema (`39` paths) and [api.generated.ts](../../frontend/src/types/api.generated.ts) |

*(Note: Playwright Chromium E2E tests are configured in `.github/workflows/ci.yml`; headless Chromium was not cached locally, so browser journeys were verified via Vitest + `vitest-axe` and live browser manual walkthrough.)*

---

## 3. Measured Benchmark Evidence (`QA-02` & `GRAPH-06`)

All figures below come directly from recorded benchmark result artifacts in this repository.

### A. Hybrid PQC (`HYBRID_PQC_V1`) & Mail Overhead ([crypto_mail.json](../../tests/benchmarks/results/crypto_mail.json))
Measured on `2026-12-17T23:02:57Z` inside `endpoint-alice` (`liboqs 0.12.0`, `cryptography 44.0.0`, Python `3.11.18`, 16 CPUs):

| Attachment | Repeats | PQC `protect_mime` p50 / p95 | PQC `verify_and_open` p50 / p95 | Classical Seal / Open p50 | Plaintext MIME → Outer Wire MIME | Ratio | Fits Postfix (32 MiB) |
|---|---:|---:|---:|---:|---:|---:|:---:|
| **1 KiB** | 50 | `1.669 ms` / `2.009 ms` | `1.506 ms` / `1.660 ms` | `0.101 ms` / `0.134 ms` | `2,462 B` → `13,434 B` | `5.4565x` | Yes |
| **1 MiB** | 15 | `44.947 ms` / `46.837 ms` | `27.599 ms` / `28.996 ms` | `0.248 ms` / `0.278 ms` | `1,417,577 B` → `2,562,297 B` | `1.8075x` | Yes |
| **10 MiB** | 5 | `467.315 ms` / `1,663.682 ms` | `319.102 ms` / `851.004 ms` | `2.253 ms` / `2.238 ms` | `14,166,053 B` → `25,524,467 B` | `1.8018x` | Yes |

- Fixed per-message PQC header fields: `ephemeral_x25519_b64` (`44 B`), `ml_kem_ct_b64` (`1,452 B`), `signature_b64` (`ML-DSA-65`, `4,412 B`).
- `ML-KEM-768 + X25519` encapsulate/decapsulate (`~0.10 ms` p50) and `ML-DSA-65` sign/verify (`~0.08–0.10 ms` p50) are sub-millisecond; multi-MB envelope latency is dominated by JSON/Base64 MIME encoding.

### B. ML Anomaly Detection Holdout Metrics ([ml_metrics.json](../../tests/benchmarks/results/ml_metrics.json))
Evaluated on a leakage-free, run-grouped synthetic holdout split (`655` sessions, `116` anomalous, `train_contains_only_benign: true`, `test_rows_identical_to_a_train_row: 0`):

| Detector | Holdout Recall | Holdout Precision | Holdout FPR (All) | PR-AUC |
|---|---:|---:|---:|---:|
| Critical/High Rules Baseline | `6.0%` | `70.0%` | `0.6%` | — |
| `iforest-v1` | `82.76%` | `50.0%` | `17.81%` | `0.8294` |
| **`iforest-v2`** (active) | **`90.52%`** | **`61.76%`** | **`12.06%`** | **`0.8987`** |

### C. GraphRAG vs. Vector-Only Retrieval ([benchmark-results.json](../../backend/app/knowledge/benchmark-results.json))
Evaluated across 10 curated cryptographic standards/advisory questions (`5` documents, `14` chunks, `deterministic-hash-384-v1` embeddings):

| Retrieval Method | Recall@5 | MRR | Mean Latency (ms) |
|---|---:|---:|---:|
| Vector-only baseline | `1.0` | `1.0` | `0.5186 ms` |
| **Hybrid GraphRAG (Full-text + Vector + Graph RRF)** | **`1.0`** | **`1.0`** | **`1.1926 ms`** |

*(Caveat: 5-document / 14-chunk in-memory synthetic corpus; demonstrates citation equivalence and bounded sub-2 ms RRF fusion rather than large-scale Neo4j latency.)*

---

## 4. Non-Negotiable Security Invariants (Verified)

1. **Zero central plaintext or private keys:** Mail bodies, attachments, and private keys (`keystore.enc.json`) never leave `endpoint/` or browser memory. Live Dovecot `/var/mail/bob/cur/` contains only `Content-Type: application/x-cipheriq-envelope` ciphertext (`0` plaintext matches).
2. **LLM zero write authority:** The 6-agent orchestrator (`gemini-3.5-flash-lite` + deterministic fallback) only invokes allowlisted typed tools injected with server-side `tenant_id`/`actor_id`/`scope_id`, bounded at `20` tool calls.
3. **Human separation-of-duties + exact `plan_hash`:** Analysts propose; a separate `approver` must bind the exact 64-char SHA-256 `plan_hash` before expiry; `operator` executes idempotently; `verifier` is independent.
4. **Fail-closed & No Fake Green:** Missing TLS 1.3 passive fields stay `unknown`; revoked (`carol@lab.cipheriq.test`) or un-enrolled recipients hold required-PQC mail; tampered envelopes are quarantined; classical transport findings stay open even after application-layer PQC protection is verified.
5. **Multi-tenant isolation:** Switching `tenant-a` ↔ `tenant-b` isolates all REST resources, Neo4j traversals (`$tenant_id`), WebSockets (`1008` on mismatch), and Verification records.

---

## 5. Reproducible 7-Step Live Demo Runbook

1. **Overview & Forensic Upload (`/overview`, `/forensics`):** Upload `cyber-range/captures/s01_tls13_classical.pcap` and `s02_plaintext_smtp.pcap` as `analyst` (`tenant-a`, scope `5c0be000-0000-4000-8000-000000000001`).
2. **Findings, Quantum Posture & GraphRAG (`/findings`, `/quantum`, `/graph`):** Show `KEX_CLASSICAL` (`HNDL`), `MAIL_PLAINTEXT` (critical override), 5 posture dimensions with explicit `unknown` coverage, and `asset_exposure_paths` in Cytoscape.
3. **6-Agent Orchestration (`/agents`):** Launch a run on the affected asset; watch `Reconnaissance`, `Threat Intelligence`, `Risk Intelligence` (`gemini-3.5-flash-lite`), `Compliance`, `Remediation`, and `Verification` execute live and pause at `AwaitingApproval`.
4. **Approval Gate (`/remediation`):** Switch role to `approver`, verify denial has zero side effects or mismatch fails `409`, then type the `plan_hash` prefix and approve; switch to `operator` and execute.
5. **Real Hybrid PQC Email (`/mail`):** Send from `alice@cipheriq.test` to `bob@cipheriq.test` with a secret phrase; verify `PQC verified` in Bob's inbox, then run:
   ```bash
   docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml exec dovecot \
     sh -c 'grep -rn "x-cipheriq-envelope" /var/mail/'
   ```
   and confirm the secret plaintext has zero matches in `/var/mail/`. Also trigger **Tamper (`S08`)** and **Revoked Recipient (`carol@lab.cipheriq.test`, `S09`)** to show fail-closed behavior.
6. **Independent Verification (`/remediation`):** Run verification on the `action_id` and show Message Protection (`unknown` without external observer receipts) separated from MTA Transport (`KEX_CLASSICAL` stays open — **No Fake Green**).
7. **Forensic Reports & Audit (`/reports`, `/admin`):** Generate JSON/HTML/PDF reports, verify SHA-256 manifest, inspect `/audit`, and toggle `tenant-a` → `tenant-b` to show isolation.

---

## 6. Known Limitations & Parked R2 Scope

- **Parked Post-Hackathon (`team-execution-plan.md` §2):** Prometheus/Grafana (`OPS-02`), backup/restore & tabletop drills (`OPS-03`, `OPS-04`), Gmail/Outlook OAuth (`EXT-01`), transparent IMAP proxy (`EXT-02`), simulated QKD (`EXT-03/04`), hybrid MTA TLS upgrade (`EXT-05`), and Kubernetes (`EXT-08`).
- **Signed Verification Observer:** `endpoint/` does not yet auto-submit signed 3-party Ed25519 receipts (`VERIFICATION_RECEIPT_PUBLIC_KEYS`) by default, so `/remediation` honestly reports message verification as `unknown` in standard lab runs unless provisioned out-of-band.
- **ML Topology Caveat:** `iforest-v2` exhibits elevated benign FPR on the unseen `wan-congested` topology (`tests/benchmarks/results/ml_metrics.json`), illustrating why PSI drift monitoring (`ML-02`) and rule authority separation are enforced.
