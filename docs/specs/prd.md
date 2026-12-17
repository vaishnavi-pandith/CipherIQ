# Product requirements document

Status: planned baseline v0.1. Scope and acceptance IDs are defined by the [tracker](../planning/requirements.md). R1 is a complete research-grade product, not a narrow demo.

## User journeys

| Journey | Preconditions | Expected result |
|---|---|---|
| Audit email environment | Analyst has authorized capture or target scope | Session timeline, crypto inventory, evidence-backed findings and unknowns |
| Prioritize migration | Findings, organizational data lifetime and asset criticality | Explainable dimensional scores and dependency-aware migration plan |
| Enroll identity | Authenticated sender/recipient and trusted enrollment | Public bundle published; private keys stay local; compatibility visible |
| Send secure mail | Recipient supports approved profile | Local wrapping, standard relay, verified local decryption; no plaintext at relay |
| Investigate autonomously | Operator starts scoped run or authorized event triggers it | Six roles contribute tools, graph context and traceable plan |
| Remediate and verify | Exact plan approved and current policy passes | Action receipt, independent verification, open residual risks and rollback if required |
| Audit/report | Auditor has tenant access | Export redacted findings with sources and evidence references |

## Functional scope

All M01–M14 modules in [architecture](../architecture/system.md) are R1. Implement both offline capture upload and live lab capture, TLS audit, inventory, risk/ML, endpoint crypto and mail integration, six-agent workflows, hybrid GraphRAG, policy/approvals, verification, dashboard, reports and cyber range. Implement user/organization roles, audit and evidence retention. Retain provider integration, simulated QKD, full IMAP transparency and hybrid TLS as gated extensions as defined in the tracker.

## Nonfunctional requirements

- Security: fail closed for required protection, isolation across tenants, no secrets in LLM context, audited scoped actions, secure local custody and authenticated directory.
- Reliability: idempotent jobs and actions, bounded retries, durable workflow checkpoints, explicit unknown/failure states, backpressure, restore drills.
- Performance: record p50/p95 latency, attachment overhead, ingest throughput, graph lag and queue depth on a specified machine. Initial lab targets in [evaluation](../testing/evaluation.md), not measured claims.
- Accessibility: keyboard navigation, labels, focus states, readable charts plus tables; color never sole status indicator.
- Usability: explain remediation requirements and blocking reasons; no fake green indicators or silent fallback.

## Release definition

R1 requires all R1 tracker items verified with reproducible evidence. Conditional R2 features need their own acceptance runs and clear limitations. A research prototype must not be represented as production safe. See [gates](../planning/gates.md).
