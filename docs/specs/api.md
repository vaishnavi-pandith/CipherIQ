# REST and WebSocket API contract

Draft contract v1; implement with FastAPI/Pydantic, generate OpenAPI, and test against typed React client. Base `/api/v1`. Authenticated tenant and actor derived from verified session/token, never trusted request body. TLS in deployment, short-lived sessions/tokens, CORS allowlist, CSRF for cookie mutations. All IDs UUID except canonical knowledge IDs. Times UTC ISO 8601. Mutations that create jobs/actions use `Idempotency-Key`; return same operation for same key/body, 409 for key reused with different body. Long jobs return 202 with job ID and status URL. List endpoints use bounded cursor pagination, filters, stable sort. Do not expose raw sensitive data or cross-tenant existence.

| Verb/path | Request / response essentials | Role |
|---|---|---|
| POST /captures | multipart capture + authorized scope reference → capture_id/job_id | analyst |
| GET /captures/{id} | metadata, hash, status, visibility | analyst |
| POST /scans | asset IDs, scope ID, approved profile → job_id | analyst |
| GET /jobs/{id} | stage, progress, error code, resource reference | analyst |
| GET /assets | filters → assets and pagination | viewer |
| GET /sessions | capture/asset filters → observations | analyst |
| GET /sessions/{id} | observed fields and evidence locators | analyst |
| GET /findings | severity/status/asset filters | viewer |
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
| GET /keys/{identity} | authenticated active public bundle and trust metadata | scoped endpoint |
| POST /identities/{id}/rotate | new public bundle, proof, expected version | endpoint/admin |
| POST /identities/{id}/revoke | key_id, reason, expected version | admin |
| GET /policies | scoped policies and versions | viewer |
| POST /policies | versioned draft and conditions | admin |
| POST /policies/{id}/activate | expected version, approval if required | admin |
| POST /graph/query | typed template ID and bounded params → nodes/edges/evidence | analyst |
| POST /knowledge/search | query and optional approved filters → citations/subgraph | analyst |
| POST /endpoint/telemetry | authenticated metadata event + dedup ID | endpoint |
| GET /endpoint/policies | signed/versioned scoped policy snapshot | endpoint |
| POST /reports | scope, format, snapshot → job_id | auditor |
| GET /reports/{id} | status and authorized artifact locator | auditor |
| GET /audit | redacted paginated records | auditor |
| WS /ws/agents/{run_id} | authenticated redacted event stream, sequence replay via REST | analyst |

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
