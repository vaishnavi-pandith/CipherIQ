# Data model and persistence

Use PostgreSQL for authoritative app records, Neo4j for derived relationship projection, Redis for cache/queues, S3-compatible storage for original objects. All tenant-owned records have tenant_id, created_at, updated_at where mutable, stable UUID and relevant version. Composite tenant/ID foreign keys or equivalent database constraints prevent cross-tenant references; use RLS where feasible and explicit service-level checks. Append-only evidence/audit records use restricted roles. Use Alembic migrations and transactional outbox.

| Table | Key fields beyond base | Constraints / relations |
|---|---|---|
| organizations | name, retention_policy | unique slug |
| users / memberships | external_subject, role, tenant | unique membership, identity auth separate |
| authorized_scopes | allowed_targets, purpose, approver, expiry | immutable version, referenced by scans |
| assets | kind, hostname, criticality, confidentiality_years | tenant natural key; historical observations |
| captures | object_key, sha256, size, status, scope_id | unique tenant/hash or explicit new ingest run |
| network_sessions | capture_id, stream_id, endpoints, observed_at, protocol, tls_fields, visibility | unique capture/stream |
| crypto_inventory | asset/session IDs, canonical_algorithm, role, negotiated, observed_at | observation history |
| evidence | object_key or locator, hash, kind, source_version, observed_at | immutable, tenant restricted |
| findings | asset/session, rule_id/version, severity, status, evidence_refs | dedup key, status history |
| risk_assessments | asset/scope, dimension scores, coverage, weights_version, findings_refs | immutable snapshot |
| ml_models | model_version, artifact hash, features, metrics | approved activation, immutable version |
| agent_runs | scope, objective, stage, budgets, checkpoint_ref | optimistic revision |
| agent_events | run_id, seq, tool, status, redacted details | unique run/seq |
| remediation_plans | targets, actions, policy_version, snapshot, plan_hash, expires_at | immutable once proposed |
| approvals | plan_id, plan_hash, actor, decision, expiry | scoped decision and audit |
| action_executions | plan_id, idempotency_key, receipt, status | unique tenant/key, no duplicate effects |
| verification_results | action_id, before/after, evidence_ids, verdict | independent actor/service |
| identities / public_keys | verified email, public bundle, profile, fingerprint, key epoch, status | immutable key material; no private key |
| key_events | key_id, action, reason, actor | append-only |
| security_policies | version, scope, conditions, status | one active version per policy subject |
| message_events | endpoint_id, message_id, profile, outcome, policy_version | metadata only; unique endpoint/event ID |
| knowledge_documents | canonical URL, version, checksum, reviewed_status | source manifest; graph chunks in Neo4j |
| audit_logs | actor, action, resource, outcome, correlation_id | append-only access restricted |
| reports | scope, snapshot, format, object_hash, status | protected artifact references |
| jobs | kind, status, attempts, idempotency_key, error | durable status |
| outbox_events | event_id, aggregate_id, revision, payload, publish_state | transaction with source changes |
| graph_projection_state | consumer, last_event, lag, revision | reconcile and rebuild |

Neo4j schema is in [GraphRAG](graphrag.md); document chunks and embeddings live there, not pgvector. Store raw PCAP/source docs/reports under tenant-prefixed opaque object keys, content hashes and encryption at rest. Authorize each download, use short-lived scoped links if supported. Redis keys include tenant and purpose, TTL and bounded memory; no secrets or authoritative approvals. Endpoint local stores: encrypted private keys, replay records, local queue, pinned trust anchors and policy cache; never sync private content to SQL/Neo4j. Deletion reconciles graph projection, objects, caches and audit policy. Establish migrations, indexing for tenant/time/status and event idempotency in foundation.
