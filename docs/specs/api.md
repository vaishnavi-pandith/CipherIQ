# REST and WebSocket API contract

Draft contract v1; implement with FastAPI/Pydantic, generate OpenAPI, and test against typed React client. Base `/api/v1`. Authenticated tenant and actor derived from verified session/token, never trusted request body. TLS in deployment, short-lived sessions/tokens, CORS allowlist, CSRF for cookie mutations. All IDs UUID except canonical knowledge IDs. Times UTC ISO 8601. Mutations that create jobs/actions use `Idempotency-Key`; return same operation for same key/body, 409 for key reused with different body. Long jobs return 202 with job ID and status URL. List endpoints use bounded cursor pagination, filters, stable sort. Do not expose raw sensitive data or cross-tenant existence.

| Verb/path | Request / response essentials | Role |
|---|---|---|
| POST /captures | multipart capture + authorized scope reference → capture_id/job_id | analyst |
| GET /captures | status/scope filters, cursor → capture metadata (hash, size, status; no payloads) | analyst, auditor, admin |
| GET /captures/{id} | metadata, hash, status, visibility | analyst |
| POST /scans | asset IDs, scope ID, approved profile → job_id | analyst |
| GET /jobs/{id} | stage, progress, error code, resource reference | analyst |
| GET /assets | kind/criticality filters, cursor → assets and pagination | viewer |
| GET /sessions | capture_id/asset_id/protocol/visibility filters, cursor → observations (timeline order) | analyst |
| GET /sessions/{id} | observed fields and evidence locators | analyst |
| GET /findings | severity/status/category/rule_id/asset_id/session_id/capture_id filters, cursor | viewer |
| GET /findings/{id} | evidence, rule version, status | viewer |
| GET /risk/posture | dimension scores, coverage, critical overrides | viewer |
| GET /quantum/readiness | HNDL exposure, dependencies, roadmap | viewer |
| POST /agents/runs | objective, target IDs, scope ID → run_id | analyst |
| GET /agents/runs/{id} | stage, evidence and plan IDs, budget | analyst |
| POST /agents/runs/{id}/cancel | reason → cancelled or stopping | analyst |
| GET /agents/runs/{id}/events | since sequence, cursor → redacted events | analyst |
| POST /remediation/plans | findings, target IDs → plan/job ID | analyst |
| GET /remediation/plans/{id} | exact plan, hash, expected effects | operator |
| POST /approvals/{id} | decision, plan_hash, reason → record | approver |
| POST /remediation/plans/{id}/execute | plan_hash, approval_id → action/job ID | operator or scoped service |
| POST /verification | action_id or authorized test scope → job_id | operator |
| GET /verification/{id} | verdict, before/after, evidence | viewer |
| POST /identities | verified enrollment, public bundle, proof | endpoint/admin |
| GET /identities | status/email-prefix filters, cursor → public bundles, fingerprints, epochs, status (never private keys) | viewer |
| GET /keys/{identity} | authenticated active public bundle and trust metadata | scoped endpoint |
| POST /identities/{id}/rotate | new public bundle, proof, expected version | endpoint/admin |
| POST /identities/{id}/revoke | key_id, reason, expected version | admin |
| GET /policies | scoped policies and versions | viewer |
| POST /policies | versioned draft and conditions | admin |
| POST /policies/{id}/activate | expected version, approval if required | admin |
| GET /graph/templates | → allowlisted template catalogue (ID, required params, path pattern, default depth) | viewer |
| POST /graph/query | typed template ID (enum) and bounded params → nodes/edges/evidence | analyst |
| POST /knowledge/search | query and optional approved filters → citations/subgraph | analyst |
| POST /endpoint/telemetry | authenticated metadata event + dedup ID | endpoint |
| GET /endpoint/policies | signed/versioned scoped policy snapshot | endpoint |
| POST /reports | scope, format, snapshot → job_id | auditor |
| GET /reports/{id} | status and authorized artifact locator | auditor |
| GET /audit | redacted paginated records | auditor |
| WS /ws/agents/{run_id} | authenticated redacted event stream, sequence replay via REST | analyst |

### List filters and pagination (Sprint 1)

Every list endpoint accepts `limit` (1–200, default 50) and an opaque `cursor`, and returns `{items, next_cursor, total}`. Filters are optional and combined with AND. The server always applies tenant scope from the token, never from query parameters. Default sort is stable: findings by `observed_at` desc then `id`; sessions by `observed_at` asc then `id` (timeline order). `GET /findings?capture_id=` resolves through the finding's session.

### GraphRAG template catalogue (Sprint 1)

`template_id` is a closed enum: `asset_exposure_paths(asset_id)`, `session_crypto_profile(session_id)`, `algorithm_standards(algorithm_id)`, `affected_assets_by_algorithm(algorithm_id)`, `finding_evidence(finding_id)`. Missing required params → 422 `GRAPH_TEMPLATE_PARAMS_MISSING`; a client-supplied `tenant_id` param → 422 `GRAPH_TEMPLATE_PARAM_FORBIDDEN`; `max_depth` ≤ 3. See [graphrag](graphrag.md#template-catalogue).

Example requests/responses (synthetic placeholders; actual IDs UUID):

```json
{
  "objective": "Assess classical-only mail key establishment",
  "target_asset_ids": ["asset-01"],
  "scope_id": "scope-01"
}
```

```json
{
  "run_id": "run-01",
  "status": "queued",
  "status_url": "/api/v1/agents/runs/run-01"
}
```

Finding fields: `id`, `asset_id`, `session_id`, `rule_id`, `rule_version`, `category`, `severity`, `status`, `observed_at`, `evidence_ids`, `confidence`, `visibility`, `recommendation_ids`. Unknown fields nullable, explicit reason. Error envelope: `{"error":{"code":"POLICY_DENIED","message":"Action is not allowed","request_id":"req-01","retryable":false}}`. HTTP 400 malformed, 401 unauthenticated, 403 forbidden, 404 absent or non-visible resource, 409 conflict/stale approval, 413 oversize, 422 validation, 429 throttled, 503 unavailable. No raw stack traces. Separate liveness/readiness `/health/live`, `/health/ready` (restricted details). No central decrypt endpoint; local endpoint client protocol requires separate security review.
