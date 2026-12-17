# Delivery roadmap

Planning assumption: four part-time developers, approximately 16 weeks; full scope is ambitious and depends on integration/review. Not a deadline or guarantee. R1 targets complete research-grade platform; R2 items remain on backlog with individual acceptance criteria. Do not trade security controls for speed. Work in parallel but integrate vertical slices weekly.

| Milestone | Weeks | Deliverables / dependency |
|---|---|---|
| G0 Foundation | 1–2 | repo, CI, contracts, auth skeleton, threat model, version compatibility, ontology, synthetic-data policy |
| G1 Range | 2–3 | isolated Postfix/Dovecot, endpoints, labelled captures, repeatable scenarios |
| G2 Audit/risk | 3–6 | ingestion, parser, TLS rules, inventory, SQL/outbox, dimensional scores, UI basics |
| G3 PQC/identity | 4–7 | provider interface, reviewed protocol, keys, local encryption/verification, negative vectors |
| G4 Mail integration | 6–9 | SMTP/IMAP adapter, compatibility, hold/retry, policy and metadata receipts |
| G5 Graph/ML | 4–10 | ontology, graph sync, curated ingestion, hybrid retrieval, evaluation baseline, ML model |
| G6 Agents/policy | 9–12 | six roles, supervisor, approval, bounded retries, durable checkpoints, verification |
| G7 Product integration | 3–13 | React pages in parallel, real API/event integration, reporting and graph explorer |
| G8 Hardening/release | 12–16 | integration/security tests, benchmarks, docs, observability, deployment, demo and restore |
| G9 Extensions | after core gates / parallel when safe | full transparent IMAP, provider interop, simulated QKD, hybrid TLS and other optional items |

## Team ownership (proposed, assign names at kickoff)

A — network/risk/ML/range. B — endpoint crypto, keys, mail integration. C — FastAPI, graph, agentic AI, policies. D — React, UI/API integration, reporting, release QA. All review security-sensitive changes; assign a separate verifier/reviewer for crypto and action execution. If team differs, rebalance by module. Every work item has a DRI and reviewer in the actual issue tracker.

## First sprint checklist

1. Approve baseline scope, synthetic-data policy, trust boundaries and module contracts. Resolve protocol/provider review owner.
2. Initialize repo with React/Vite TS, FastAPI, PostgreSQL, Neo4j, Redis, object storage skeleton; Docker Compose, CI and secrets template.
3. Create lab mail delivery with two test identities and capture fixture manifest; no real external mail.
4. Implement capture upload → parse job → observed session → finding → React display, with actual evidence.
5. In parallel run provider primitive self-tests and choose reviewed hybrid construction; seed graph ontology and source manifests.
6. Demo slice, record tests and risks, update requirements status and next sprint. No placeholder marked complete.

## Dependency and change management

G3 wire protocol review blocks hybrid interoperability; G4 requires local key trust and G1; G5 dynamic ingestion requires G2 outbox; G6 actions require G4, G5 and approval gateway; G8 requires all R1 gates. Dashboard may use labelled mocks during development but release uses real contracts. Review tracker weekly, link PRs/CI/artifacts and update ADRs for changes. Estimate extensions separately after validating prerequisites.
