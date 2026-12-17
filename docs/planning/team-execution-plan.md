# Team execution and 20-hour hackathon sprint plan

> **Clock & checkpoints:** Built for a **20-hour hackathon** starting today at **3:30 PM**, targeting **Evaluation 1 at 7:00 PM**, **Evaluation 2 at 12:00 AM**, and **Final Evaluation tomorrow (~11:30 AM)**.
>
> **Team-size assumption:** Tailored for **3 developers total** (`Dev 1`, `Dev 2`, `Dev 3`). If you have **4 developers total** (`you + 3 others`), move `frontend/` and `contracts/` to `Dev 4` and keep `backend/app/reporting/`, `infrastructure/`, and `tests/` with `Dev 3`—matching the 4-person A/B/C/D split in [roadmap.md](roadmap.md).

## 1. 20-hour timeline & evaluation checkpoints

| Window | Duration | Sprint | Hard Deadline / Judge Deliverable |
|---|---|---|---|
| **3:30 PM – 4:00 PM** | 0.5 h | **Sprint 0: Contract Freeze & Bootstrap** | Single green `main` commit (`docker compose up -d`, `alembic upgrade head`, `liboqs` smoke check, stub routers, OpenAPI TS codegen). |
| **4:00 PM – 7:00 PM** | 3.0 h *(merge at 6:35 PM)* | **Sprint 1 → Eval 1 (7:00 PM)** | **Live Audit + Risk + GraphRAG + `liboqs` Proof:** Upload real lab PCAPs (`S01`–`S05`), classify TLS/STARTTLS, render 5-dimension posture, explore Neo4j paths in Cytoscape, and run live `liboqs` hybrid KATs. |
| **7:30 PM – 12:00 AM** | 4.5 h *(merge at 11:30 PM)* | **Sprint 2 → Eval 2 (12:00 AM)** | **E2E PQC Mail + 6 Agents + Approval Gate:** Real Alice → Postfix → Dovecot → Bob hybrid PQC email with attachments, all 6 LangGraph agents streaming in React Flow, exact plan-hash approval/denial, and tamper/revoked-key rejection (`S08`, `S09`). |
| **12:30 AM – 6:30 AM** | 6.0 h *(staggered 2h rest)* | **Sprint 3: Verification, Reports & Hardening** | Independent before/after verifier (transport flag stays open after app PQC!), JSON/HTML/PDF forensic reports, ML anomaly engine, security negative suite (`S12`, `S13`), and crypto/GraphRAG metrics. |
| **6:30 AM – 11:30 AM** | 5.0 h *(freeze at 8:00 AM)* | **Sprint 4 → Final Eval (Tomorrow)** | **8:00 AM code freeze.** Full bug bash, 3 timed runs of the 7-step script in [demo.md](../testing/demo.md), offline replay fallback recording, and pitch deck with live measured numbers. |

---

## 2. 20-hour pragmatic simplifications (zero architecture compromise)

To ship the complete [demo.md](../testing/demo.md) loop in 20 hours without cutting security invariants or any of the 6 agents:

### Keep 100% real (judge-facing core)
- **Cyber range (`M14`):** Isolated Docker Postfix + Dovecot + local CA + TShark/Scapy scenarios (`S01`–`S05`, `S07`–`S09`).
- **Forensics & Risk (`M01`–`M04`):** Deterministic TShark/PyShark parser, all 9 rules in [forensics.md](../specs/forensics.md), 5 independent risk dimensions with explicit `unknown` and critical overrides in [risk.md](../specs/risk.md), plus Isolation Forest session anomaly scoring (`S01` baseline).
- **Hybrid PQC & Mail (`M05`–`M07`):** Real `liboqs` (`ML-KEM-768` + ephemeral `X25519` → `HKDF-SHA256` with domain separation → `AES-256-GCM` + `ML-DSA-65`) over canonical signed `application/x-cipheriq-envelope` MIME, replay cache, local `aiosmtpd` + `imaplib` adapters, and local `/mail` browser bridge.
- **GraphRAG, Agents, Policy & Verification (`M08`–`M11`):** Neo4j native vector + full-text + bounded Cypher hybrid retrieval, all 6 LangGraph agents with PostgreSQL checkpoints and typed tool gateway, canonical plan-hash approval/denial gate, and independent before/after verifier.
- **Console & Reports (`M12`–`M13`):** React + Vite + Tailwind + shadcn/ui + React Flow + Cytoscape.js + Recharts + JSON/HTML/WeasyPrint PDF export.

### Simplify for 20-hour velocity
- **Local hash-addressed `ObjectStore` adapter** (behind `core/interfaces.py`) on a shared Docker volume instead of provisioning and configuring MinIO—zero change to SHA-256 evidence integrity or API contracts.
- **FastAPI `BackgroundTasks` + PostgreSQL `jobs` & `outbox_events` polling** instead of separate Celery/Redis worker containers for Sprint 1–2 (keeps `docker-compose.yml` lean and debuggable; preserves transactional outbox + idempotency).
- **Lean 10-table initial Alembic migration** (`organizations`, `users`, `authorized_scopes`, `assets`, `captures`, `network_sessions`, `findings`, `risk_assessments`, `identities`, `security_policies`, `remediation_plans`, `approvals`, `action_executions`, `verification_results`, `agent_runs`, `agent_events`, `outbox_events`, `reports`, `audit_logs`, `jobs`) covering 100% of the 7-step demo without unused boilerplate.
- **Seeded RBAC + Tenant Switcher** (`analyst`, `approver`, `operator`, `auditor`, `admin` across `tenant-a` and `tenant-b`) issuing real signed JWTs so you can demonstrate denial (`403`) and cross-tenant isolation (`S13`) in one click during evaluation.
- **10-question curated GraphRAG vs. vector-only benchmark** (`GRAPH-06`) instead of 30 questions—enough to show hard retrieval/citation comparison numbers at Final Evaluation.

### Explicitly park as post-hackathon / R2 (do not touch in 20h)
- Prometheus/Grafana (`OPS-02`), Kubernetes (`EXT-08`), backup/restore drills (`OPS-03`), Gmail/Outlook OAuth (`EXT-01`), simulated ETSI QKD (`EXT-03`, `EXT-04`), full transparent IMAP proxy (`EXT-02`), and hybrid TLS lab (`EXT-05`).

---

## 3. Zero-merge-conflict ownership matrix

Every directory, router, schema file, background-job module, and Docker Compose file has **exactly one owner**. No two developers edit the same file in parallel.

| Role | Core Focus | Modules | Exclusively Owned Paths |
|---|---|---|---|
| **Dev 1** | **Data Plane, Crypto, Mail & Forensics** | `M01`–`M05`, `M06` (local), `M07`, `M14` | `cyber-range/` (incl. `docker-compose.lab.yml`)<br>`endpoint/` (own `pyproject.toml`)<br>`backend/app/forensics/`, `backend/app/tls_audit/`, `backend/app/risk_engine/`, `backend/app/ml_engine/`<br>`backend/app/api/routes/{captures,sessions,findings,risk}.py`<br>`backend/app/schemas/{forensics,risk}.py`<br>`backend/app/jobs/forensics_jobs.py` |
| **Dev 2** | **Control Plane, GraphRAG, Agents & Policy** | Core DB/Auth, `M06` (directory), `M08`–`M11` | `backend/app/{core,auth,models,outbox,integrations}/`<br>`backend/migrations/` *(single Alembic owner)*<br>`knowledge-base/`, `backend/app/knowledge/`, `backend/app/graph_projector/`<br>`backend/app/agents/`, `backend/app/policies/`, `backend/app/verification/`<br>`backend/app/api/routes/{identities,policies,graph,agents,remediation,verification,endpoint_api,ws}.py`<br>`backend/app/schemas/{agents,graph,policy,identity,verification}.py`<br>`backend/app/jobs/{graph_sync,agent_jobs}.py` |
| **Dev 3** | **React Console, Reporting, Contracts & Ops/QA** | `M12`, `M13`, `QA` | `frontend/` (own `package.json`)<br>`contracts/` (OpenAPI lock + TS codegen + JSON schemas)<br>`backend/app/reporting/`<br>`backend/app/api/routes/{reports,audit}.py`<br>`backend/app/schemas/reporting.py`<br>`backend/app/jobs/report_jobs.py`<br>`infrastructure/`, `.github/`, `tests/`, root `docker-compose.yml` |

### Why this split eliminates the 8 classic merge-conflict hotspots

1. **`backend/app/main.py` (Router registration):** Pre-create and register all 14 stub routers once in **Sprint 0**. Nobody edits `main.py` again.
2. **Alembic migration chain (`backend/migrations/`):** **Dev 2 is the sole migration owner.** Dev 2 creates the complete initial migration in Sprint 0—preventing `Multiple head revisions` conflicts.
3. **Python dependencies:** Pin all backend libraries from [tech-stack.md](../architecture/tech-stack.md) in `backend/pyproject.toml` during Sprint 0. Keep `endpoint/pyproject.toml` completely separate so Dev 1's native `liboqs-python` / `aiosmtpd` / `keyring` dependencies never touch the backend lockfile.
4. **Docker Compose:** Split into root `docker-compose.yml` (Postgres, Neo4j, Backend, Frontend — Dev 3) and `cyber-range/docker-compose.lab.yml` (Postfix, Dovecot, TShark, Alice/Bob endpoints — Dev 1). Run together via `docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml up -d`.
5. **Cross-module Python calls:** In Sprint 0, freeze typed `Protocol` interfaces in `backend/app/core/interfaces.py` (`ObjectStore`, `ForensicsService`, `RiskService`, `MLAnomalyService`, `GraphRAGService`, `PolicyService`, `VerificationService`). Dev 2's LangGraph tools code against those interfaces immediately without waiting on Dev 1.
6. **Frontend vs. Backend decoupling:** Export `contracts/openapi.json` from the Sprint 0 stub routers and auto-generate `frontend/src/types/api.generated.ts`. Dev 3 builds UI pages against real types using a clearly labelled `VITE_USE_MOCKS` toggle (per [roadmap.md](roadmap.md)) and flips each page to live endpoints before each evaluation merge.
7. **Background job modules:** Keep three isolated files (`forensics_jobs.py`, `graph_sync.py` + `agent_jobs.py`, `report_jobs.py`) so no two developers ever modify a shared worker entrypoint.
8. **Git discipline & `CODEOWNERS`:** Branch as `dev1/<slice>`, `dev2/<slice>`, `dev3/<slice>`, **rebase onto `main`**, and squash-merge **30 minutes before each evaluation** (6:35 PM, 11:30 PM, and 8:00 AM). Only Dev 3 updates [requirements.md](requirements.md) once at Final Freeze.

#### Ready-to-copy `.github/CODEOWNERS`

```text
# Replace @dev1, @dev2, @dev3 with your GitHub usernames in Sprint 0

# Dev 1: Data Plane, Crypto, Mail & Forensics
/cyber-range/                           @dev1
/endpoint/                              @dev1
/backend/app/forensics/                 @dev1
/backend/app/tls_audit/                 @dev1
/backend/app/risk_engine/               @dev1
/backend/app/ml_engine/                 @dev1
/backend/app/api/routes/captures.py     @dev1
/backend/app/api/routes/sessions.py     @dev1
/backend/app/api/routes/findings.py     @dev1
/backend/app/api/routes/risk.py         @dev1
/backend/app/schemas/forensics.py       @dev1
/backend/app/schemas/risk.py            @dev1
/backend/app/jobs/forensics_jobs.py     @dev1

# Dev 2: Control Plane, GraphRAG, Agents & Policy
/backend/app/core/                      @dev2
/backend/app/auth/                      @dev2
/backend/app/models/                    @dev2
/backend/app/outbox/                    @dev2
/backend/app/integrations/              @dev2
/backend/migrations/                    @dev2
/knowledge-base/                        @dev2
/backend/app/knowledge/                 @dev2
/backend/app/graph_projector/           @dev2
/backend/app/agents/                    @dev2
/backend/app/policies/                  @dev2
/backend/app/verification/              @dev2
/backend/app/api/routes/identities.py   @dev2
/backend/app/api/routes/policies.py     @dev2
/backend/app/api/routes/graph.py        @dev2
/backend/app/api/routes/agents.py       @dev2
/backend/app/api/routes/remediation.py  @dev2
/backend/app/api/routes/verification.py @dev2
/backend/app/api/routes/endpoint_api.py @dev2
/backend/app/api/routes/ws.py           @dev2
/backend/app/schemas/agents.py          @dev2
/backend/app/schemas/graph.py           @dev2
/backend/app/schemas/policy.py          @dev2
/backend/app/schemas/identity.py        @dev2
/backend/app/schemas/verification.py    @dev2
/backend/app/jobs/graph_sync.py         @dev2
/backend/app/jobs/agent_jobs.py         @dev2

# Dev 3: React Console, Reporting, Contracts & Ops/QA
/frontend/                              @dev3
/contracts/                             @dev3
/backend/app/reporting/                 @dev3
/backend/app/api/routes/reports.py      @dev3
/backend/app/api/routes/audit.py        @dev3
/backend/app/schemas/reporting.py       @dev3
/backend/app/jobs/report_jobs.py        @dev3
/infrastructure/                        @dev3
/.github/                               @dev3
/tests/                                 @dev3
/docker-compose.yml                     @dev3
/docs/planning/requirements.md          @dev3
```

---

## 4. Sprint 0 — Pre-code decisions & bootstrap (3:30 PM – 4:00 PM)

Resolve the blocking items in [open-questions.md](open-questions.md) in the first 10 minutes, then push one green bootstrap commit to `main` by **4:00 PM**:

- **Kickoff locks (3:30 – 3:40 PM):**
  - `O1`: `HYBRID_PQC_V1` = `X25519` + `ML-KEM-768` → `HKDF-SHA256` (domain-separated context binding) → `AES-256-GCM` + `ML-DSA-65` over canonical JSON/CBOR MIME `application/x-cipheriq-envelope` (record in [ADR-004](../decisions/ADR-004-crypto.md)).
  - `O3`: Browser `/mail` talks directly to Alice/Bob local endpoint HTTP bridge (`127.0.0.1:8101` / `127.0.0.1:8102`) with strict CORS + session token; central FastAPI never sees plaintext.
  - `O4`: Signed challenge-response Proof-of-Possession on `POST /identities` + local lab test CA.
  - `O6`/`O7`/`O14`: Pick Gemini or Claude API key, pin Postgres 16 + Neo4j 5 (with vector/full-text indexes), and enforce `$tenant_id` on every tenant Neo4j node/query.
- **Parallel 20-minute scaffold (3:40 – 4:00 PM):**
  - **Dev 2:** `backend/` FastAPI `main.py` with all 14 stubbed routers ([api.md](../specs/api.md)), `core/interfaces.py`, seeded JWT auth/RBAC middleware, initial Alembic migration, and `outbox_events` helper.
  - **Dev 3:** `frontend/` Vite + React + TS + Tailwind + shadcn/ui shell, root `docker-compose.yml`, `.env.example` ([setup.md](../runbooks/setup.md)), `.github/CODEOWNERS`, `contracts/openapi.json` export + TS typegen.
  - **Dev 1:** `endpoint/` Dockerfile verifying `liboqs-python` import + `ML-KEM-768`/`ML-DSA-65` self-test on Hour 1, plus `cyber-range/docker-compose.lab.yml` skeleton.

> **4:00 PM Gate:** `docker compose up -d`, `alembic upgrade head`, `pytest`, `npm run build`, and `liboqs` self-test all pass on `main`. Branch into `dev1/*`, `dev2/*`, `dev3/*`.

---

## 5. Evaluation-by-evaluation split-step plan

### Sprint 1 → Evaluation 1 at 7:00 PM (4:00 PM – 7:00 PM)

*Goal: Impress Eval 1 judges with live PCAP ingestion, deterministic TLS/STARTTLS findings, 5-dimension quantum posture, Neo4j GraphRAG path exploration, and working `liboqs` hybrid crypto primitives.*

| Dev | Build Window (4:00 PM – 6:35 PM) | Req IDs |
|---|---|---|
| **Dev 1** | 1. Stand up isolated Postfix + Dovecot + local CA in `cyber-range/` and generate labelled `.pcap` fixtures + SHA-256 manifest for `S01` (TLS 1.3 classical KEX), `S02` (plaintext), `S03` (deprecated TLS), `S04` (missing STARTTLS), `S05` (untrusted cert).<br>2. Implement `forensics/` + `tls_audit/` (magic/size check, SHA-256 local ObjectStore save, TShark/PyShark parser, all 9 rules, crypto inventory, outbox emit) + `risk_engine/` (5 independent dimensions, coverage, explicit `unknown`, critical override, HNDL).<br>3. Wire `captures.py`, `sessions.py`, `findings.py`, `risk.py`, `forensics_jobs.py` + run `liboqs` hybrid KAT smoke script for Eval 1 demo. | `LAB-01..02`<br>`NET-01`, `NET-03..07`<br>`RISK-01..02` |
| **Dev 2** | 1. Create Neo4j constraints/indexes (`knowledge/ontology.py`) and seed `knowledge-base/` with NIST FIPS 203/204, RFC 8446/5321/3207, and sample CVEs + Sentence Transformers embeddings + native vector/full-text indexes.<br>2. Implement `graph_projector/` + `graph_sync.py` projecting `outbox_events` (`SessionObserved`, `FindingCreated`, `RiskAssessed`) into tenant-scoped Neo4j nodes.<br>3. Implement `knowledge/retrieval.py` (hybrid full-text + vector + bounded Cypher max depth 3, RRF fusion) + `graph.py` routes.<br>4. Implement Central Key Directory (`identities.py`: enroll with PoP, lookup, rotate, revoke) and Policy Engine (`policies.py`: deny-wins, fail-closed). | `GRAPH-01..05`<br>`KEY-01` (central)<br>`POL-01` |
| **Dev 3** | 1. Build React layout, seeded RBAC/tenant switcher (`analyst`/`approver`/`auditor`), and accessible status badges (`verified`, `failed`, `partial`, `unknown`).<br>2. Build `/overview`, `/forensics` (capture upload + session timeline + TLS detail + unknowns), `/findings`, `/quantum` (5-dimension Recharts + HNDL), `/graph` (Cytoscape.js exposure explorer + citations panel), `/keys`, `/policies`.<br>3. Connect all Sprint 1 pages to live FastAPI routes during 6:35 PM merge. | `UI-01`, `UI-02`, `UI-06` |

- **6:35 PM – 7:00 PM (Merge & Rehearsal):** Rebase & merge all three branches to `main`. Verify **Eval 1 Demo Checklist**:
  1. Upload `S01` and `S02` captures in `/forensics` → real sessions & findings appear with evidence hashes.
  2. Show `/quantum`: TLS 1.3 passes transport while `KEX_CLASSICAL` flags HNDL exposure; missing TLS 1.3 fields show `unknown` (never fake 100%).
  3. Click into `/graph`: Cytoscape traverses `Asset → NetworkSession → CryptoAlgorithm → Vulnerability/Standard (FIPS 203)` with citations.
  4. Show CLI/test proof of `liboqs` `ML-KEM-768 + X25519 + ML-DSA-65` hybrid vector passing.

---

### Sprint 2 → Evaluation 2 at 12:00 AM (7:30 PM – 12:00 AM)

*Goal: Deliver the full centerpiece loop for Eval 2—real hybrid PQC email round trip through Postfix/Dovecot, all 6 LangGraph agents live in React Flow, exact plan-hash approval/denial, and tamper/revoked-key rejection.*

| Dev | Build Window (7:30 PM – 11:30 PM) | Req IDs |
|---|---|---|
| **Dev 1** | 1. Build `endpoint/crypto_engine/`: `HYBRID_PQC_V1` (`ML-KEM-768 + X25519` + `HKDF-SHA256` + `AES-256-GCM` + `ML-DSA-65`), canonical signed MIME `application/x-cipheriq-envelope`, durable SQLite replay DB, and negative test suite (`S08` tamper/wrong key/replay/downgrade).<br>2. Build `endpoint/key_management/`: local encrypted keystore, PoP enrollment to Dev 2's `/identities`, rotation & revocation checks.<br>3. Build `endpoint/smtp_proxy/` (`aiosmtpd` on `:1025`, hold on incompatible/revoked `S09`, BCC split `S11`), `endpoint/imap_adapter/` (`imaplib` local verify/decrypt `S07`), `endpoint/telemetry/` (metadata-only receipts to central `/endpoint/telemetry`), and local HTTP bridge (`:8101`/`:8102`) for React `/mail`. | `PQC-01..04`<br>`KEY-01..02` (local)<br>`MAIL-01..04` |
| **Dev 2** | 1. Build `backend/app/agents/`: LangGraph supervisor with PostgreSQL checkpointer, pinned Gemini/Claude structured-output adapter, bounded budgets (20 tool calls, 2 retries, 5 min), typed tool gateway (no raw plaintext/keys/Cypher), and all **6 agents** (`Reconnaissance`, `Risk Intelligence`, `Remediation`, `Verification`, `Compliance`, `Threat Intelligence`).<br>2. Build `backend/app/policies/` Approval & Execution Gateway: canonical `plan_hash`, human approval (blocks self-approval & expired plans), idempotent `action_executions`, restricted executor pushing signed policy updates to endpoints, reversible rollback.<br>3. Build `/ws/agents/{run_id}` WebSocket streamer + REST `seq` replay ([events.md](../specs/events.md)). | `AI-01..08`<br>`POL-02..03`<br>`DATA-02` |
| **Dev 3** | 1. Build `/agents` (React Flow live 6-agent graph, WebSocket event stream + REST reconnect replay, redacted tool call feed, cancel button).<br>2. Build `/remediation` (proposed plan JSON diff, `plan_hash` badge, Approve / Deny buttons, execution status, rollback button).<br>3. Build `/mail` (Alice/Bob compose & inbox talking directly to Dev 1's local endpoint bridge—showing PQC verified badge, held status for revoked recipients, and tampered message rejection). | `UI-03`, `UI-04`, `UI-05` |

- **11:30 PM – 12:00 AM (Merge & Rehearsal):** Rebase & merge to `main`. Verify **Eval 2 Demo Checklist**:
  1. Trigger LangGraph run from `/agents` → watch all 6 roles execute typed GraphRAG & audit tools live in React Flow.
  2. Demonstrate **denial** of an unsafe/unauthorized action in `/remediation` (zero side effects), then **approve** the exact scoped `plan_hash` enabling `HYBRID_PQC_V1`.
  3. Send an email with attachment from Alice → Postfix → Dovecot → Bob in `/mail`: inspect Dovecot/Postfix queue to prove relay stores ciphertext only; Bob verifies & decrypts locally.
  4. Trigger tampered envelope (`S08`) and revoked/incompatible recipient (`S09`) → both fail closed with explicit reason and no plaintext release.

---

### Sprint 3 — Independent Verification, Reports, ML & Security Suite (12:30 AM – 6:30 AM)

*Goal: Close the verification loop, add ML anomaly detection + JSON/HTML/PDF forensic reports, and run security/benchmark evidence. Rotate 2-hour staggered rest blocks cleanly using separate branches.*

| Dev | Overnight Tasks (12:30 AM – 6:30 AM) | Req IDs |
|---|---|---|
| **Dev 1** | 1. Implement `ml_engine/`: session feature extractor + Isolation Forest trained on benign `S01` group-split baseline (`score_session` integrated into Risk Intelligence tool).<br>2. Implement authorized active TLS probe (`forensics/active_probe.py` with scope/SSRF guard) and phased migration roadmap (`risk_engine/roadmap.py`).<br>3. Run crypto & mail overhead benchmarks (1 KiB, 1 MiB, 10 MiB synthetic attachments) + ML held-out metrics and save results under `tests/benchmarks/`. | `ML-01..02`<br>`NET-02`<br>`RISK-03`<br>`QA-02` (crypto/ML) |
| **Dev 2** | 1. Implement `backend/app/verification/`: independent before/after verifier (separate service role), collecting endpoint metadata receipts + fresh transport probe, explicitly keeping classical transport finding open when only message-level PQC is applied.<br>2. Run negative verification & security regression suite (`S12` prompt injection, stale approval, denied tool; `S13` cross-tenant REST/Graph/WS isolation; forged receipt / missing telemetry handling).<br>3. Run 10-question GraphRAG vs. vector-only comparison script and record metrics. | `VER-01..02`<br>`GRAPH-06` (10-q)<br>`QA-01` (security) |
| **Dev 3** | 1. Implement `backend/app/reporting/` (`reports.py`, `audit.py`, `report_jobs.py`): immutable assessment snapshot → JSON, escaped HTML, and WeasyPrint PDF (external URL fetch disabled) with SHA-256 evidence manifest.<br>2. Build `/reports`, `/assets`, and `/admin` (audit log + health view) UI pages and wire `/remediation` before/after verification panel.<br>3. Write automated Playwright/API smoke script walking the 7-step demo end-to-end. | `REP-01..02`<br>`UI-05`<br>`QA-01` (UI) |

---

### Sprint 4 → Final Evaluation Tomorrow (6:30 AM – 11:30 AM)

- **6:30 AM – 7:45 AM (Final Integration & Bug Bash):** Merge Sprint 3 branches onto `main`. Run full end-to-end walkthrough; fix only demo-blocking bugs.
- **8:00 AM — HARD CODE FREEZE:** Tag `v0.1-hackathon` on `main`. No risky refactors after 8:00 AM.
- **8:00 AM – 9:30 AM (Evidence, Tracker & Fallback):**
  - **Dev 1 + Dev 2:** Freeze benchmark summary (`p50/p95` crypto overhead, ML precision/recall, GraphRAG vs. vector-only metrics, 100% negative security suite pass).
  - **Dev 3:** Record a 3-minute clean screen capture of the live 7-step demo as an emergency fallback (clearly labelled offline replay per [demo.md](../testing/demo.md)) and batch-update [requirements.md](requirements.md) with verified statuses and test links.
- **9:30 AM – 11:30 AM (3 Timed Dry Runs & Pitch):** Rehearse the 7-step live demo 3 times against a clean `docker compose up` reset so it runs under 5 minutes without a hitch.

---

## 6. Non-negotiable security invariants (never cut for speed)

Even under a 20-hour clock, **never** violate the invariants in [threat-model.md](../architecture/threat-model.md):

1. **Zero central plaintext or private keys:** Private keys stay in `endpoint/` local storage; central Postgres, Neo4j, Redis, central logs, React `localStorage`, and LLM prompts never receive mail bodies or private keys.
2. **LLM has zero authority:** Agents only call typed read/propose tools; mutations require server-side RBAC + exact `plan_hash` approval + execution-time revalidation.
3. **Fail closed & no fake green:** Untrusted/revoked recipients hold required-PQC mail; tampered envelopes reject plaintext; missing passive TLS 1.3 fields show `unknown`; application PQC never clears an open classical-transport finding.
