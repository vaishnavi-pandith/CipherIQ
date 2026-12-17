# M09 — Cryptographic Security Knowledge Graph and hybrid GraphRAG

## Model

Neo4j stores two logically linked graphs: curated security knowledge and tenant-scoped infrastructure observations. PostgreSQL is authoritative for operational records; graph projection is asynchronous, rebuildable and never authorizes actions. No standalone vector DB or pgvector. Native vector indexes + full-text + parameterized Cypher traversal via Neo4j GraphRAG Python and driver.

| Label | Identity / key properties |
|---|---|
| Organization, Asset, NetworkSession | stable tenant-scoped UUID, observation time, source ID |
| Protocol, CryptoAlgorithm, CipherSuite | canonical registry ID, name, version, category |
| Certificate | fingerprint, validity, observed source (not secret) |
| Vulnerability, Threat, AttackTechnique | canonical ID, version, status |
| Standard, Document, Chunk | publisher, URL, edition, section, hash, retrieved time; chunk text/embedding/version |
| Remediation, SecurityPolicy | ID, version, prerequisites, scope |
| Identity | tenant ID, public identity ID, approved capabilities only |
| Finding, Evidence, AgentRun | operational IDs, observed status, timestamps, evidence references |

Relationships: `OWNS`, `HANDLES`, `USES_PROTOCOL`, `NEGOTIATES`, `HAS_CERTIFICATE`, `HAS_FINDING`, `SUPPORTED_BY`, `VULNERABLE_TO`, `STANDARDIZED_BY`, `MITIGATED_BY`, `REQUIRES`, `SUPPORTS`, `INVESTIGATES`, `VERIFIED_BY`, `CONTAINS`, `CITES`, `SUPERSEDES`. Use `NEGOTIATES` for actual selected mechanism (not mere offers); distinct `OFFERS` for candidates. Qualify algorithm threats with conditions, never generic categorical vulnerability conclusions. Each assertion stores source evidence, tenant or public namespace, confidence, validity interval, extractor/rule version. Stable IDs and unique constraints; model cardinality and indexes during implementation. Keep historical observations and validity rather than erasing.

## Ingestion and sync

Static: fetch allowlisted NIST/IETF/NVD/MITRE/CWE/CERT-In sources, store hash/version/license, parse chunks, extract schema-constrained entities and relations, normalize aliases, deduplicate, validate evidence/section, quarantine unreviewed claims, generate embeddings locally (Sentence Transformers baseline) and index. Track superseded standards. No automatically trusted LLM assertions.

Dynamic: deterministic parsers/rules generate typed records → commit PostgreSQL plus outbox in one transaction → projector idempotently upserts by stable ID/version → record lag and reconcile/rebuild. Preserve tenant boundaries at all hops. Reject stale or out-of-order events; tombstone/deletion rules and retention sync. Do not put raw captures/mail or secrets in graph. Authorization filters before retrieval; shared public knowledge must not link unauthorized tenant paths.

## Retrieval

1. Normalize query, resolve exact IDs/entities, choose scoped query type.
2. Use full-text for CVE/RFC/algorithm IDs, vector similarity for concepts, graph traversal for dependencies and prerequisite paths; bounded max depth (initial 3, configurable), top-k (initial 10), timeout and result cap.
3. Fuse ranked results (e.g., reciprocal rank fusion), deduplicate, expand evidence, filter validity and tenant, return cited subgraph plus source chunks and uncertainty. Exact impact queries prioritize structured traversal, not LLM text-to-Cypher.
4. Agents receive structured results, not direct DB credentials. Read-only typed tools and parameterized templates; no arbitrary model-generated Cypher in R1. Public graph writes use dedicated curator; tenant projection writer separate. Final policy checks use current authoritative SQL state.

Example scoped template (illustrative, add scope to every tenant node):

```cypher
MATCH (a:Asset {tenant_id: $tenant_id})-[:HANDLES]->(s:NetworkSession {tenant_id: $tenant_id})
MATCH (s)-[:NEGOTIATES]->(c:CryptoAlgorithm {canonical_id: $algorithm_id})
RETURN a.id, s.id, c.canonical_id LIMIT $limit
```

## Template catalogue

Frozen for Sprint 1. The source of truth is `GraphTemplateId` in `backend/app/schemas/graph.py` and `GRAPH_TEMPLATE_CATALOGUE` in `backend/app/api/routes/graph.py`, served at `GET /api/v1/graph/templates`. The React `/graph` explorer and agent tools both use only these IDs. `$tenant_id` is always injected server-side.

| template_id | Required params | Path pattern | Default depth |
|---|---|---|---|
| `asset_exposure_paths` | `asset_id` | Asset→NetworkSession→CryptoAlgorithm→Vulnerability/Standard | 3 |
| `session_crypto_profile` | `session_id` | NetworkSession→CryptoAlgorithm; Finding→NetworkSession | 2 |
| `algorithm_standards` | `algorithm_id` | CryptoAlgorithm→Standard/Vulnerability (e.g. FIPS 203/204, RFC 8446) | 2 |
| `affected_assets_by_algorithm` | `algorithm_id` | CryptoAlgorithm←NetworkSession←Asset | 2 |
| `finding_evidence` | `finding_id` | Finding→NetworkSession←Asset; Finding→Standard | 3 |

Adding a template is a contract change: extend the enum and catalogue, re-export `contracts/openapi.json`, and regenerate frontend types.

Tools: `find_affected_assets`, `get_asset_dependencies`, `get_session_crypto_profile`, `find_applicable_standards`, `find_remediation_paths`, `check_recipient_compatibility` (authoritative recheck), `retrieve_security_knowledge`, `get_evidence_subgraph`, `compare_security_snapshots`, `find_related_vulnerabilities`. Return evidence IDs, version/as-of and source citations. UI Cytoscape.js exposure explorer with filters, path highlight, source panel, expansion cap. Evaluate vector-only baseline using same corpus/model, exact ID and multi-hop questions, retrieval recall, path correctness, citation support, latency and token cost. See [evaluation](../testing/evaluation.md).
