# Technology stack

| Layer | Selected baseline | Notes |
|---|---|---|
| UI | React, Vite, TypeScript, Tailwind, shadcn/ui, Lucide | No Next.js; React Router, Zustand, TanStack Query |
| Visualizations | React Flow, Cytoscape.js, Recharts | Workflow, knowledge graph, trends respectively |
| Backend | Python, FastAPI, Pydantic, SQLAlchemy, Alembic | Typed REST + WebSocket |
| Persistence | PostgreSQL, Neo4j, Redis, S3-compatible object store (MinIO candidate) | PostgreSQL authority; Neo4j native vector/full-text indexes; no pgvector dependency |
| Jobs | Celery + Redis, transactional outbox | Retry-safe workers, scheduling, reconciliation |
| Agentic AI | LangGraph, LangChain integrations, Gemini or Claude provider adapter | Persistent checkpoints, bounded tool use; model choice open |
| Retrieval | neo4j-graphrag-python, Neo4j Python driver, Cypher, Sentence Transformers | Hybrid retrieval; pin embedding model/version |
| ML | scikit-learn, pandas/numpy as needed | Isolation Forest baseline, optional supervised classifier |
| Forensics | TShark/PyShark, Scapy, OpenSSL, testssl.sh | Restricted authorized scope; deterministic metadata |
| PQC | liboqs + liboqs-python; Python cryptography | Lab-only, replaceable provider; reviewed hybrid construction required |
| Secrets | OS keyring, OpenBao candidate | Local private keys, restricted service secrets |
| Mail | Postfix, Dovecot, aiosmtpd, imaplib | imaplib is a client library, not a full proxy implementation |
| Reporting | WeasyPrint, JSON, HTML | Escaped, redacted evidence exports |
| Ops | Docker Compose, GitHub Actions, Prometheus, Grafana | Kubernetes conditional; OpenTelemetry optional |
| Tests | pytest, Playwright; frontend unit runner (Vitest candidate) | Fixtures, contract and end-to-end testing |

Version pinning: establish compatibility matrix during foundation, pin Python/Node/base images and native libraries by reviewed version/digest, commit lockfiles and SBOM. Check Neo4j edition/index capabilities, OS keyring behavior, liboqs/openssl compatibility, MinIO distribution/license and model provider retention policy before selecting exact versions. Do not label untested versions as current or supported. See [open questions](../planning/open-questions.md).
