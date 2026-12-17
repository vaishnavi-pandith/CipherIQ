# Test strategy

Use pytest for backend/endpoint, frontend unit runner, Playwright for UI, Docker integration fixtures. CI runs deterministic unit/contract tests on each PR; isolated integration/range and security regression on protected branches; benchmark on fixed documented hardware. Store test report with commit, versions, fixture hash and environment. Requirements tracker acceptance column defines specific expected outcomes.

| Test family | Coverage | Release evidence |
|---|---|---|
| Forensics | protocol/port mismatches, TCP gaps, TLS visible fields, unknown cert/payload, malformed/oversized PCAP, capture dedup | fixture ground truth vs observed |
| Risk | deterministic rules, lifetime sensitivity, unknown coverage, critical override, residual transport after PQC | versioned expected outputs |
| Crypto | provider known-answer tests, reviewed hybrid vectors, AES-GCM/signature tamper, malformed serialization, replay, wrong key, rotation, multi-recipient | independent vector/results; no secrets |
| Mail | real SMTP/IMAP round trip, binary/HTML attachments, held messages, auth/TLS failure, outage/ambiguous delivery, duplicate/BCC | sender/relay/recipient evidence |
| Graph | ontology constraints, dedup, provenance, stale facts, outbox replay/delete, hybrid retrieval, scoped paths | curated query ground truth |
| ML | group splits, missing features, deterministic-only baseline, drift and threshold tests | dataset/model manifest and metrics |
| Agents | six roles, typed tools, budget, checkpoint resume, idempotency, model outage, fake citations, prompt injection | event log and action ledger |
| Policy/auth | role permissions, tenant isolation, approved exact hash, stale/expired/denied approval, scan scope, SSRF rejection | negative tests no effects |
| Verification | real before/after, false receipt, missing telemetry, unchanged transport, partial failure, rollback | independent verdict evidence |
| UI | all routes, filters, accessibility, error/loading/unknown, graph limits, WebSocket replay, local endpoint integration | Playwright results |
| Reports | JSON/HTML/PDF consistency, provenance, escaping, redaction, download scope | sample synthetic artifacts |
| Operations | worker crash, storage/DB outage, backup restore, graph rebuild, upgrade rollback, observability | runbook exercise logs |

Security gates: no private keys/plaintext in central DB/LLM/logs; 100% pass for enumerated negative authorization and crypto integrity cases; no unresolved critical vulnerabilities in own platform. These are acceptance targets, not existing test results. Scan dependencies and container images; verify pinned artifacts. Test authorization at API, object storage, websocket, graph retrieval, executor and endpoint. Adversarial agent test data should be synthetic and never given unrestricted tools. Document gaps and review failures instead of fabricating passing metrics.
