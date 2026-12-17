# Data flow and trust boundaries

## 1. Audit → plan → authorize → verify

```mermaid
sequenceDiagram
  participant O as Operator
  participant API as FastAPI
  participant W as Forensic worker
  participant DB as PostgreSQL
  participant G as Neo4j GraphRAG
  participant A as LangGraph
  participant P as Policy executor
  participant E as Endpoint
  participant V as Independent verifier
  O->>API: Upload capture / authorize scoped scan
  API->>W: Queue job with tenant and scope
  W->>DB: Commit observations + findings + outbox
  DB-->>G: Project validated graph events
  O->>API: Start investigation
  API->>A: Run objective and scope
  A->>G: Retrieve evidence and compatible remediations
  A->>P: Propose typed plan
  P-->>O: Approval if required
  O->>P: Approve exact plan hash
  P->>E: Apply approved policy version
  E-->>P: Action result / receipt
  P->>V: Trigger independent verification
  V->>DB: Store new evidence and verdict
  DB-->>G: Project verified state
  API-->>O: Report and events
```

If verification fails, mark failed/partial, preserve evidence, optionally roll back approved reversible actions, then escalate or bounded retry. Missing telemetry is unknown, not safe. Stale graph projections cannot authorize an action.

## 2. Protected message data path

```mermaid
sequenceDiagram
  participant A as Alice local endpoint
  participant K as Public key directory
  participant M as Existing SMTP/IMAP servers
  participant B as Bob local endpoint
  A->>K: Resolve authenticated active Bob bundle
  K-->>A: Public keys / capabilities / version
  Note over A: Validate policy, encrypt MIME, sign envelope locally
  A->>M: Send protected MIME using TLS
  M-->>B: Retrieve protected envelope using TLS
  B->>K: Resolve trusted Alice verification identity
  Note over B: Validate profile, signature, replay state and AEAD; decrypt locally
  B-->>B: Render original body and attachments
  A-->>K: No private keys sent
```

SMTP routing addresses, size, timing and possibly outer headers remain visible. Generic subject can reduce content leakage but may affect usability. A successful MIME signature does not establish transport safety or protect endpoints from compromise.

## 3. Graph ingestion

```mermaid
flowchart LR
  Docs[Versioned standards / advisories] --> Parse[Parse and chunk]
  Parse --> Extract[Schema-constrained extraction]
  Extract --> Validate[Resolve entities / review / evidence]
  Validate --> K[Security graph + text and vector indexes]
  PCAP[Authorized capture / telemetry] --> F[Deterministic parser and rules]
  F --> P[PostgreSQL + transactional outbox]
  P --> X[Idempotent projector]
  X --> I[Scoped infrastructure graph]
  I & K --> R[Hybrid retrieval / path evidence]
  R --> A[Agent tool result]
```

Static assertions retain source, section, validity and confidence. Dynamic facts retain observed time, capture/telemetry ID, parser version and tenant. Preserve history; do not overwrite old observations as though they never existed.
