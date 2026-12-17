# CipherIQ — project documentation

**Agentic AI-powered post-quantum email security and cryptographic posture management**

Baseline v0.1 | 2026-12-17 | Planning specification; no implementation is asserted. The project documentation lives in `docs/` and is intended as persistent project context for developers and coding assistants.

CipherIQ audits existing SMTP/IMAP/POP3 infrastructure, assesses classical and post-quantum exposure, protects mail content at trusted endpoints using a hybrid cryptographic profile, and verifies approved remediation. Six specialized LangGraph agents use a Neo4j-backed hybrid GraphRAG service and deterministic security tools. React + Vite is the frontend. Email is the complete current domain; other protocols are extension points, not promised current integrations.



## Read in this order

| Need | Canonical document |
|---|---|
| Product, theory, scope | [Overview](docs/overview.md), [Theory](docs/research/theory.md), [PRD](docs/specs/prd.md) |
| Build and architecture | [System architecture](docs/architecture/system.md), [Data flows](docs/architecture/data-flow.md), [Stack](docs/architecture/tech-stack.md), [Repository](docs/architecture/repository.md) |
| Security foundations | [Threat model](docs/architecture/threat-model.md), [PQC](docs/specs/pqc.md), [Mail proxy](docs/specs/mail-proxy.md), [Key management](docs/specs/key-management.md), [Policy](docs/specs/policy.md) |
| Detection and AI | [Forensics](docs/specs/forensics.md), [Risk](docs/specs/risk.md), [ML](docs/specs/ml.md), [GraphRAG](docs/specs/graphrag.md), [Agents](docs/specs/agents.md), [Verification](docs/specs/verification.md) |
| Interfaces and product | [API](docs/specs/api.md), [Data model](docs/specs/data-model.md), [Events](docs/specs/events.md), [Frontend](docs/specs/frontend.md), [Reports](docs/specs/reporting.md) |
| Execution | [Roadmap](docs/planning/roadmap.md), [Team execution plan](docs/planning/team-execution-plan.md), [Requirements tracker](docs/planning/requirements.md), [Milestone gates](docs/planning/gates.md), [Open decisions](docs/planning/open-questions.md), [Known gaps](docs/gaps/README.md), [Review notes](docs/reviews/README.md) |
| Testing and delivery | [Test plan](docs/testing/test-plan.md), [Cyber range](docs/testing/cyber-range.md), [Evaluation](docs/testing/evaluation.md), [Demo](docs/testing/demo.md) |
| Operations | [Setup](docs/runbooks/setup.md), [Deploy](docs/runbooks/deploy.md), [Incident response](docs/runbooks/incident-response.md), [Troubleshooting](docs/runbooks/troubleshooting.md), [Backup](docs/runbooks/backup-restore.md) |
| Decisions and history | [ADR index](docs/decisions/README.md), [Meeting notes](docs/meetings/README.md), [Archive](docs/archive/README.md), [Source notes](docs/research/sources.md) |
| Coding assistant context | [AGENTS.md](docs/AGENTS.md) |

## How to use the docs

The requirement IDs in the tracker are the scope contract. Each is linked to a specification, a milestone and a testable acceptance condition. A requirement is complete only when code, tests, documentation and reproducible evidence exist; do not equate a mock dashboard or a successful LLM answer with a completed feature. Update status and link PRs/test artifacts as work proceeds. Approved ADRs and the threat model constrain implementation; record deviations as new ADRs. Open decisions block only the corresponding dependent work.

Conventions: MUST = required for the specified release; SHOULD = preferred unless a documented tradeoff; MAY = optional. `Planned`, `In progress`, `Blocked`, `Verified`, `Deferred` are tracker statuses. All initial work is Planned unless explicitly conditional. R1 denotes the complete research-grade release; R2 denotes conditional/extension scope. Production deployment has a separate safety gate. Dates and owners in the roadmap are estimates, not commitments.
