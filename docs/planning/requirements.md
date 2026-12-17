# Requirements traceability and completion tracker

All statuses are initially **Planned** (R1) or **Conditional** (R2 and production gate). No code, deployment, or tests are asserted. R1 includes all core modules and all six agents; R2 preserves optional/conditional commitments rather than erasing them. Provider testing is expected where authorized accounts are available; lack of access is a blocker to record, not an automatic pass. Production is a separate gate. Future protocols (HTTPS/VPN/SSH/cloud/API) are not current deliverables.

Update each row with owner, status, PR/test/evidence link; a requirement is verified only when its acceptance condition and [definition of done](gates.md) pass. The scope/release columns are proposed planning classifications, review at kickoff. See [roadmap](roadmap.md) for dependencies.

| ID | Release | Gate | Specification | Requirement | Acceptance evidence | Status | Owner / PR / evidence |
|---|---|---|---|---|---|---|---|
| FND-01 | R1 | G0 | [repository](../architecture/repository.md) | Repository, pinned dev stack and CI | Fresh checkout bootstrap and test pipeline pass | Planned | TBD |
| FND-02 | R1 | G0 | [threat-model](../architecture/threat-model.md) | Trust boundaries and synthetic-data constraints | Threat review signed; data-plane and control-plane isolation tested | Planned | TBD |
| FND-03 | R1 | G0 | [api](../specs/api.md) | Authentication, tenant and typed API contracts | Contract and role/tenant tests pass | Planned | TBD |
| LAB-01 | R1 | G1 | [cyber-range](../testing/cyber-range.md) | Isolated Postfix/Dovecot lab with two endpoints | Synthetic mail round trip; no public relay or egress | Planned | TBD |
| LAB-02 | R1 | G1 | [cyber-range](../testing/cyber-range.md) | Labelled PCAP and telemetry scenario dataset | Regenerate fixture manifests and verify hashes/labels | Planned | TBD |
| NET-01 | R1 | G2 | [forensics](../specs/forensics.md) | PCAP/PCAPNG upload, storage and parsing | Valid capture parsed; malformed/oversized rejected; dedup verified | Planned | TBD |
| NET-02 | R1 | G2 | [forensics](../specs/forensics.md) | Authorized live capture and active TLS probes | Scope enforced; sensor/probe observations stored and traceable | Implemented (active probe only), unreviewed | Dev 1 · `forensics/active_probe.py`, `jobs/probe_jobs.py` · [review](../reviews/2026-12-18-dev1-sprint3.md) · [GAP-018](../gaps/GAP-018-dev1-sprint3-unexecuted.md); live capture sensor not in scope |
| NET-03 | R1 | G2 | [forensics](../specs/forensics.md) | SMTP, IMAP, POP3 and TCP session reconstruction | Core protocol fixtures classified; gaps/retransmits handled | Planned | TBD |
| NET-04 | R1 | G2 | [forensics](../specs/forensics.md) | STARTTLS/STLS and TLS handshake analysis | Offered vs negotiated values and upgrade outcomes correct | Planned | TBD |
| NET-05 | R1 | G2 | [forensics](../specs/forensics.md) | Deprecated versions, weak ciphers, plaintext and downgrade indicators | Versioned rules match labelled fixtures; suspected vs confirmed separated | Planned | TBD |
| NET-06 | R1 | G2 | [forensics](../specs/forensics.md) | X.509, forward secrecy and observability checks | Authorized cert validation works; encrypted passive fields unknown | Planned | TBD |
| NET-07 | R1 | G2 | [forensics](../specs/forensics.md) | Cryptographic inventory and evidence timeline | Asset/session/algorithm paths link original capture locator and hash | Planned | TBD |
| RISK-01 | R1 | G2 | [risk](../specs/risk.md) | HNDL exposure and confidentiality lifetime | Classical-only exposure varies with protection and data lifetime | Planned | TBD |
| RISK-02 | R1 | G2 | [risk](../specs/risk.md) | Independent dimensional scoring, unknowns and critical overrides | No false-safe score; transport unchanged by application encryption | Planned | TBD |
| RISK-03 | R1 | G6 | [risk](../specs/risk.md) | Dependency-aware phased migration roadmap | Compatible mitigations ranked with evidence, prerequisites and assumptions | Implemented, unreviewed | Dev 1 · `risk_engine/roadmap.py`, `GET /risk/roadmap` · [review](../reviews/2026-12-18-dev1-sprint3.md) |
| PQC-01 | R1 | G3 | [pqc](../specs/pqc.md) | Lab provider abstraction, ML-KEM-768 and ML-DSA-65 | Primitive self-tests and known-answer vectors pass | Planned | TBD |
| PQC-02 | R1 | G3 | [pqc](../specs/pqc.md) | Reviewed hybrid X25519/ML-KEM combiner and AES-256-GCM | Review recorded; independent hybrid vectors pass | Planned | TBD |
| PQC-03 | R1 | G3 | [pqc](../specs/pqc.md) | Canonical signed versioned MIME envelope | Round trip and authenticated fields; tampered/unsupported envelope rejected | Planned | TBD |
| PQC-04 | R1 | G3 | [pqc](../specs/pqc.md) | Replay, wrong-key and downgrade rejection | Negative suite passes; plaintext never released on auth failure | Planned | TBD |
| KEY-01 | R1 | G3 | [key-management](../specs/key-management.md) | Authenticated enrollment and public directory | Proof of possession, trust anchor and key-substitution rejection tested | Planned | TBD |
| KEY-02 | R1 | G3 | [key-management](../specs/key-management.md) | Local private custody and key lifecycle | Rotation/revocation/expiry/recovery cases; no central private key | Planned | TBD |
| MAIL-01 | R1 | G4 | [mail-proxy](../specs/mail-proxy.md) | Local SMTP submission proxy and standard relay | Protected MIME delivered through Postfix with validated TLS | Planned | TBD |
| MAIL-02 | R1 | G4 | [mail-proxy](../specs/mail-proxy.md) | Receiving IMAP adapter and local verify/decrypt | Body and attachment bytes recovered at authorized endpoint | Planned | TBD |
| MAIL-03 | R1 | G4 | [mail-proxy](../specs/mail-proxy.md) | Compatibility, multi-recipient/BCC and legacy policy | Incompatible required-PQC held; explicit legacy only; recipient privacy tested | Planned | TBD |
| MAIL-04 | R1 | G4 | [mail-proxy](../specs/mail-proxy.md) | Queue, retry, provider credentials and local telemetry | Outage/duplicate tests, metadata-only receipts, no silent fallback | Planned | TBD |
| ML-01 | R1 | G5 | [ml](../specs/ml.md) | Versioned feature extraction and Isolation Forest | Held-out group split, no leakage, metrics recorded | Implemented, unreviewed | Dev 1 · `ml_engine/`, `ml_training/` · [model card](../ml/model-card.md), `tests/benchmarks/results/ml_metrics.json` · [review](../reviews/2026-12-18-dev1-sprint3.md) |
| ML-02 | R1 | G5 | [ml](../specs/ml.md) | Anomaly scoring, drift and model lifecycle | Model version and uncertainty displayed; rollback exercised | Implemented, unreviewed | Dev 1 · `/ml/*` routes, `/ml` page, agent tool `score_session_anomalies` · [review](../reviews/2026-12-18-dev1-sprint3.md) · [GAP-018](../gaps/GAP-018-dev1-sprint3-unexecuted.md) |
| GRAPH-01 | R1 | G5 | [graphrag](../specs/graphrag.md) | Security and infrastructure graph ontology | Constraints, canonical IDs, provenance and typed relations validated | Planned | TBD |
| GRAPH-02 | R1 | G5 | [graphrag](../specs/graphrag.md) | Curated standards/threat ingestion and source versioning | Known entities and citations verified; hallucinated edges quarantined | Planned | TBD |
| GRAPH-03 | R1 | G5 | [graphrag](../specs/graphrag.md) | SQL outbox and idempotent graph projection | Replay, lag, tombstone, reconciliation and rebuild tests pass | Planned | TBD |
| GRAPH-04 | R1 | G5 | [graphrag](../specs/graphrag.md) | Hybrid vector/full-text/Cypher retrieval | Exact and multi-hop queries return correct scoped evidence paths | Planned | TBD |
| GRAPH-05 | R1 | G5 | [graphrag](../specs/graphrag.md) | Typed GraphRAG tool gateway and tenant isolation | No arbitrary Cypher or cross-tenant traversal; bounded retrieval | Planned | TBD |
| GRAPH-06 | R1 | G5 | [evaluation](../testing/evaluation.md) | Vector-only comparison and GraphRAG research evaluation | Same-corpus baseline, metrics and caveats published | Planned | TBD |
| AI-01 | R1 | G6 | [agents](../specs/agents.md) | LangGraph supervisor, persistent checkpoints and provider adapter | Run survives interruption; bounded workflow and model error handled | Planned | TBD |
| AI-02 | R1 | G6 | [agents](../specs/agents.md) | Reconnaissance agent | Calls scoped audit/inventory tools; returns evidence and gaps | Planned | TBD |
| AI-03 | R1 | G6 | [agents](../specs/agents.md) | Risk intelligence agent | Uses deterministic scores and anomaly/graph evidence | Planned | TBD |
| AI-04 | R1 | G6 | [agents](../specs/agents.md) | Remediation agent | Generates typed compatible plan with prerequisites, no direct writes | Planned | TBD |
| AI-05 | R1 | G6 | [agents](../specs/agents.md) | Verification agent | Requests independent evidence and escalates failure | Planned | TBD |
| AI-06 | R1 | G6 | [agents](../specs/agents.md) | Compliance agent | Returns source sections and applicability without certification claim | Planned | TBD |
| AI-07 | R1 | G6 | [agents](../specs/agents.md) | Threat intelligence agent | Validated advisory identifies affected candidates and triggers scoped reassessment | Planned | TBD |
| AI-08 | R1 | G6 | [agents](../specs/agents.md) | Tool authorization, injection resistance and execution budgets | Unauthorized calls, secret access and retry loops blocked | Planned | TBD |
| POL-01 | R1 | G6 | [policy](../specs/policy.md) | Versioned policy, compatibility and scope rules | Deny wins, required protection fails closed, exceptions visible | Planned | TBD |
| POL-02 | R1 | G6 | [policy](../specs/policy.md) | Human approval and preauthorized action gateway | Exact plan hash, expiry and role revalidated; stale/denied no effects | Planned | TBD |
| POL-03 | R1 | G6 | [policy](../specs/policy.md) | Idempotent execution, audit and reversible rollback | Duplicate execution avoided; rollback verified where reversible | Planned | TBD |
| VER-01 | R1 | G6 | [verification](../specs/verification.md) | Independent before/after verification | Endpoint and transport evidence separate; fake receipt not accepted | Planned | TBD |
| VER-02 | R1 | G6 | [verification](../specs/verification.md) | Failure, partial/unknown, bounded retry and escalation | Negative scenarios retain findings and stop safely | Planned | TBD |
| UI-01 | R1 | G7 | [frontend](../specs/frontend.md) | React overview, assets, forensics and findings | Real APIs, evidence drilldown and error states work | Planned | TBD |
| UI-02 | R1 | G7 | [frontend](../specs/frontend.md) | Quantum readiness and graph explorer | Dependency paths, coverage and citations shown with bounded expansion | Planned | TBD |
| UI-03 | R1 | G7 | [frontend](../specs/frontend.md) | AI operations and remediation center | Real six-agent trace, approvals and verification shown; reconnect tested | Planned | TBD |
| UI-04 | R1 | G7 | [frontend](../specs/frontend.md) | Secure email and key management views | Trusted local integration, no central plaintext, rotation/hold visible | Planned | TBD |
| UI-05 | R1 | G7 | [frontend](../specs/frontend.md) | Policies, reports and administration | Role restrictions, scope and download controls verified | Planned | TBD |
| UI-06 | R1 | G7 | [frontend](../specs/frontend.md) | Accessible responsive UI and status labels | Keyboard, focus, contrast, loading/empty/unknown states tested | Planned | TBD |
| REP-01 | R1 | G7 | [reporting](../specs/reporting.md) | JSON, HTML and PDF forensic reports | Formats match snapshot, citations, redaction and hashes verified | Planned | TBD |
| REP-02 | R1 | G7 | [reporting](../specs/reporting.md) | Audit log and evidence chain | Access restricted; object hash tamper detected | Planned | TBD |
| DATA-01 | R1 | G2 | [data-model](../specs/data-model.md) | SQL schema, migrations and object storage | FK/tenant checks, evidence integrity and migrations exercised | Planned | TBD |
| DATA-02 | R1 | G7 | [events](../specs/events.md) | Redis/Celery jobs, outbox and WebSocket event replay | Worker restart, idempotency, sequence catch-up tested | Planned | TBD |
| OPS-01 | R1 | G8 | [deploy](../runbooks/deploy.md) | Docker deployment, CI/CD and release manifests | Pinned clean lab deployment and smoke tests succeed | Planned | TBD |
| OPS-02 | R1 | G8 | [deploy](../runbooks/deploy.md) | Prometheus/Grafana monitoring and redacted logs | Queue/lag/error metrics and alert exercise verified | Planned | TBD |
| OPS-03 | R1 | G8 | [backup-restore](../runbooks/backup-restore.md) | Backup, restore and graph rebuild | Documented restore drill passes; no private key in central backup | Planned | TBD |
| OPS-04 | R1 | G8 | [incident-response](../runbooks/incident-response.md) | Incident response, recovery and troubleshooting | Key compromise/action failure tabletop and recovery tests | Planned | TBD |
| QA-01 | R1 | G8 | [test-plan](../testing/test-plan.md) | Unit, integration, security and UI regression suite | All release-critical tests pass with results linked | Planned | TBD |
| QA-02 | R1 | G8 | [evaluation](../testing/evaluation.md) | Performance, overhead, ML and agent benchmark results | Repeatable measurements with hardware/versions and limitations | Partial: ML run; crypto pending | Dev 1 · [tests/benchmarks](../../tests/benchmarks/README.md) · [GAP-019](../gaps/GAP-019-crypto-benchmark-not-run.md); agent benchmarks not covered |
| QA-03 | R1 | G8 | [demo](../testing/demo.md) | Full reproducible end-to-end demo | Audit-to-verification flow, denial, tamper rejection and report pass | Planned | TBD |
| EXT-01 | R2 | G9 | [mail-proxy](../specs/mail-proxy.md) | Gmail and Outlook authorized account interoperability | Both tested where access available; unsupported cases explicitly blocked | Conditional | TBD |
| EXT-02 | R2 | G9 | [mail-proxy](../specs/mail-proxy.md) | Full transparent IMAP proxy | Protocol flags, UID, folders, literals and sync pass reference client tests | Conditional | TBD |
| EXT-03 | R2 | G9 | [pqc](../specs/pqc.md) | Simulated ETSI QKD key service and QKD-aided AES | Versioned simulation contract, key exhaustion and authenticated round trip | Conditional | TBD |
| EXT-04 | R2 | G9 | [pqc](../specs/pqc.md) | Simulated quantum OTP tier | One-time usage, size and authentication checks; simulation clearly labelled | Conditional | TBD |
| EXT-05 | R2 | G9 | [cyber-range](../testing/cyber-range.md) | Hybrid TLS transport lab upgrade | Actual negotiated hybrid group and validation independently observed | Conditional | TBD |
| EXT-06 | R2 | G9 | [pqc](../specs/pqc.md) | Optional SLH-DSA and S/MIME/OpenPGP interoperability | Profile review and actual cross-client interop tests; no assumed support | Conditional | TBD |
| EXT-07 | R2 | G9 | [ml](../specs/ml.md) | Supervised classifier if sufficient labelled data | Held-out metrics compared to Isolation Forest baseline | Conditional | TBD |
| EXT-08 | R2 | G9 | [deploy](../runbooks/deploy.md) | Optional Kubernetes deployment | Isolated deployment, secret isolation and rollback tested | Conditional | TBD |
| PROD-01 | Gate | G9 | [gates](../planning/gates.md) | Production-safe provider and independent review | Approved provider/protocol, independent audit and operational sign-off before sensitive data | Conditional | TBD |

## Progress

Initial baseline: 0 verified. Review weekly; do not calculate completion from documents written alone. Separate R1, R2 and production gate percentages.
