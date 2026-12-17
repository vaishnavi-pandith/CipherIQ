# System architecture

The control plane (dashboard, API, agents, graph, policy) and data plane (mail endpoints and mail servers) are distinct. The graph is a derived security context service, not a secret store or policy authority. Agents call typed tools; the endpoint never needs to send keys or plaintext to a central LLM.

```mermaid
flowchart TB
  U[Security operators] --> UI[React / Vite dashboard]
  UI <-->|REST and WebSocket| API[FastAPI gateway / Auth / RBAC]
  API --> JOB[Celery workers / scheduler]
  API --> ORCH[LangGraph supervisor / checkpoints]
  subgraph AI[Agentic control plane]
    ORCH --> REC[Reconnaissance]
    ORCH --> RISK[Risk intelligence]
    ORCH --> REM[Remediation]
    ORCH --> VER[Verification]
    ORCH --> COMP[Compliance]
    ORCH --> TI[Threat intelligence]
    REC & RISK & REM & VER & COMP & TI --> TOOL[Typed tool gateway]
  end
  TOOL --> GR[Hybrid GraphRAG retrieval]
  TOOL --> POL[Policy / approval gateway]
  TOOL --> AUD[Forensics / TLS audit]
  TOOL --> RS[Risk rules / ML]
  TOOL --> V[Independent verifier / reporting]
  GR --> N[(Neo4j: infrastructure and security graph)]
  POL --> EXEC[Authorized action executor]
  JOB --> AUD & RS & V
  API --> PG[(PostgreSQL / outbox)]
  JOB --> PG & RED[(Redis: queue and events)]
  PG --> SYNC[Graph projector]
  SYNC --> N
  AUD --> PG & OBJ[(Object storage: evidence)]
  V --> PG & OBJ
  STD[NIST / IETF / advisories / policies] --> ING[Validated knowledge ingestion]
  ING --> N & OBJ
  subgraph ENDPOINTS[Trusted endpoint data plane]
    A[Alice mail client] --> AP[Local SMTP proxy]
    AP --> AC[Local PQC engine / key store]
    AC --> MTA[Postfix / supported SMTP relay]
    MTA --> MDA[Dovecot / IMAP mail store]
    MDA --> BP[Bob receiving adapter]
    BP --> BC[Local verify and decrypt / key store]
    BC --> B[Bob mail client]
  end
  API --> DIR[Authenticated public key directory]
  DIR --> PG
  AP & BP --> DIR
  EXEC --> AP & BP
  MTA & MDA --> CAP[Authorized capture / probe]
  AP & BP --> TEL[Redacted endpoint telemetry]
  CAP & TEL --> AUD
  TEL --> V
  V --> API
  OBS[Prometheus / Grafana / CI / audit] -.-> API & JOB & EXEC
```

Arrows are logical dependencies, not permission to cross trust boundaries. Endpoint-to-control-plane links use authenticated, narrowly scoped metadata/policy APIs. Mail proxy local credentials are held only by that endpoint. Encryption happens before upstream SMTP, decryption only after retrieval at the recipient's trusted endpoint. A centralized proxy that sees plaintext would be a different trust model requiring an ADR.

## Components (module IDs)

| ID | Module | Interface / responsibility |
|---|---|---|
| M01 | Network intelligence | capture parsing, session reconstruction and telemetry ingestion |
| M02 | Cryptographic auditor | TLS/protocol checks, active probes and inventory |
| M03 | Risk intelligence | dimensional score, HNDL exposure, migration priorities |
| M04 | ML engine | versioned feature extraction, anomaly results and evaluation |
| M05 | PQC engine | endpoint-only provider abstraction, protected MIME |
| M06 | Key management | authenticated public directory; local private custody |
| M07 | Mail proxy | SMTP submission and receiving IMAP adapter |
| M08 | Agent orchestrator | supervisor, six agents, checkpoints, tool calls |
| M09 | GraphRAG | ontology, ingestion, indexed retrieval and provenance |
| M10 | Policy | target scope, approvals, compatibility, execution validation |
| M11 | Verification | independent before/after evidence and regression tests |
| M12 | Dashboard | React client, REST, live events, graph explorer |
| M13 | Reporting | forensic exports and standards mappings |
| M14 | Cyber range | reproducible test-only mail environment and dataset |

## Boundaries and deployment

Start with modular FastAPI application, worker and graph projector; separate endpoint process and isolated range. PostgreSQL is authoritative for app records; graph is rebuilt from outbox and curated documents. Redis is not a durable authority. Objects are hash-addressed with access control and retention. Use separate identities for API, worker, graph reader/writer, executor, verifier and endpoints. Production internet access is deny-by-default; advisory fetchers use allowlisted sources. See [threat model](threat-model.md).
