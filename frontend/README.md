# CipherIQ console (frontend)

> **Review status:** the Sprint 1 console was merged **without peer review**. See [review notes](../docs/reviews/2026-12-17-dev3-sprint1-console.md).

React + Vite + TypeScript + Tailwind security console. It's owned by Dev 3; see [team-execution-plan](../docs/planning/team-execution-plan.md) and [frontend spec](../docs/specs/frontend.md).

## Run

```bash
npm ci
npm run dev                          # http://127.0.0.1:5173, mock mode by default
VITE_USE_MOCKS=false npm run dev     # live: proxies /api and /health to http://127.0.0.1:8000
npm test                             # Vitest + Testing Library + axe (79 tests)
npm run test:e2e                     # Playwright journeys + WCAG 2.1 AA (needs: npx playwright install chromium)
npm run build                        # tsc -b && vite build
npm run generate:api                 # regenerate src/types/api.generated.ts from contracts/openapi.json
```

| Variable | Default | Meaning |
|---|---|---|
| `VITE_USE_MOCKS` | `true` | `false` sends requests to the live FastAPI backend. Read at build time only: mock and live data can never mix at runtime. |
| `VITE_API_BASE_URL` | empty (same origin through the dev proxy) | Absolute API origin. The Docker image sets it to `http://localhost:8000`. |
| `API_PROXY_TARGET` | `http://127.0.0.1:8000` | Dev-server proxy target. Node-side only; never sent to the browser. |

In Docker, `docker-compose.yml` passes `VITE_API_BASE_URL` and `VITE_USE_MOCKS` as build args. nginx serves the SPA with a fallback to `index.html`, so deep links like `/forensics` work.

## Architecture

| Piece | File | Rule |
|---|---|---|
| Typed API client | `src/api/client.ts` | One `openapi-fetch` client typed from `paths`. Pages call `unwrap(api.GET(...))`, never `fetch`. |
| Errors | `src/api/errors.ts` | Every failure becomes an `ApiError` (`status`, `code`, `requestId`, `retryable`). Raw response bodies are never displayed. |
| Auth | `src/stores/authStore.ts` | `POST /auth/dev-token` runs on each tenant or role switch. The JWT is kept **in memory only**. A switch clears the whole query cache, and a 401 drops the token so the next call re-issues one. |
| Query keys | `src/api/queryKeys.ts` | `useScopedKey(...)` prefixes every key with tenant and role, a second guard against cross-tenant cache hits. |
| Retries | `src/lib/queryClient.ts` | Retries only errors marked `retryable`; never 4xx. |
| Mocks | `src/mocks/` | Synthetic fixtures for scenarios S01–S05, served by a middleware keyed on the OpenAPI `schemaPath`. It applies the same RBAC role sets as the backend, honours filters and cursors, and returns 501 `MOCK_NOT_IMPLEMENTED` for unmocked routes. Loaded as a separate chunk only in mock mode; the live bundle contains no mock code. Tenant B is deliberately almost empty, to demo isolation and empty states. |
| States | `src/components/QueryState.tsx` | Loading (`role=status`), RBAC denial, error with `request_id` and Retry, empty, data. |
| Unknowns | `src/components/UnknownField.tsx` | A `null` or missing value renders **Unknown** plus a reason, never blank, 0 or "secure". |
| UI primitives | `src/components/ui/` | shadcn-style Button, Card, Table, Skeleton, Tabs, Sheet (Radix: focus trap, Esc, focus return). |

### Pages (Sprint 1)

| Route | Shows | Endpoints |
|---|---|---|
| `/overview` | Asset count, open findings by severity, posture and coverage, HNDL | assets, findings, risk/posture, quantum/readiness |
| `/assets` | Inventory with lifetime; drill-down to findings | assets |
| `/forensics` | Upload (extension, size and signature pre-check; local vs server SHA-256; job progress), captures, session timeline, session drawer (TLS fields with Unknown labels, evidence, findings, JSON export) | captures, jobs, sessions, findings |
| `/findings` | Server-side filters (options from real data), detail drawer (unknown reason, HNDL note, recommendations), deep links to session and graph | findings, assets |
| `/quantum` | Five dimensions (a `null` score draws no bar), table alternative, critical overrides, HNDL, roadmap, assumptions | risk/posture, quantum/readiness |
| `/graph` | Template picker, depth ≤ 3, Cytoscape with shape-coded nodes, one-hop expansion (150-node cap), node/edge tables, evidence refs, citations | graph/templates, graph/query, knowledge/search |
| `/keys` | Public bundles, fingerprints, epochs; recipient lookup fails closed (held) | identities, keys/{identity} |
| `/policies` | Versions, enforcement status, conditions (read-only) | policies |

### Pages (Sprint 2)

| Route | Shows | Talks to |
|---|---|---|
| `/agents` | Start a run (objective, target assets, scope). React Flow graph of the supervisor and the 6 roles, with a role table as the accessible alternative. Stage tracker for the agents.md state machine. Redacted tool-call feed shown as text only, with gateway denials visible. Cancel with a reason. Link to the proposed plan. | agents/runs, `/events?since_seq=` (REST replay), `WS /ws/agents/{id}` |
| `/remediation` | Exact plan (typed actions, preconditions, before/after diff, residual risk, raw JSON). `plan_hash` banner and expiry countdown. Approve requires typing the first 8 hash characters; Deny requires a reason. Operator execution with job progress. Independent verification verdict with before/after. Rollback disabled (GAP-015). | remediation/plans, approvals, execute, jobs, verification |
| `/mail` | Alice (`:8101`) compose with BCC and attachments, plus a recipient key preflight. Bob (`:8102`) inbox and a text-only reader. Relay evidence. S08 tamper/replay lab controls. Held S09 recipients. | **Only the local endpoint bridges** ([contracts/endpoint-bridge.md](../contracts/endpoint-bridge.md)), never the central API |

**Event stream** (`src/lib/agentStream.ts`): REST replay is the source of truth, and the WebSocket is only a push optimisation. Events are de-duplicated by `seq`. A gap in `seq` triggers a REST replay, and a dropped socket reconnects with backoff (1 s up to 10 s). While the socket is open, a 5 s safety replay still runs. In mock mode there is no socket; the page polls the replay endpoint and the synthetic run advances over time.

Pages are lazy-loaded per route, so Cytoscape, Recharts and React Flow load only on the pages that use them. Cross-page navigation passes IDs in router state, not in the URL. **The one exception** is the opaque, tenant-scoped `?run=` and `?plan=` UUIDs. They are needed so a reload can reconnect and replay, and for the agents → remediation link. The server enforces tenant scope: a tenant-A run returns 404 from tenant B, and a test covers this.

### Tests

- `src/**/__tests__`: Vitest (jsdom) for logic, pages, RBAC denial, tenant isolation and axe (no contrast in jsdom).
- `e2e/sprint1.spec.ts`: Playwright against the production build in mock mode, covering the Eval 1 journeys, RBAC, tenant isolation, fail-closed lookup, keyboard focus, and WCAG 2.1 AA scans **including colour contrast** on every page.
- `e2e/sprint2.spec.ts`: the Eval 2 journeys in mock mode. They cover agents → plan → hash-bound approval → operator execution → partial verification, and mail delivery, held recipients, tamper rejection and relay evidence, with WCAG scans.

### Page pattern

```tsx
const key = useScopedKey("findings", filters);
const query = useQuery({
  queryKey: key,
  queryFn: () => unwrap(api.GET("/api/v1/findings", { params: { query: filters } })),
});
return (
  <QueryState query={query} resource="findings" isEmpty={(d) => d.items.length === 0}>
    {(page) => <FindingsTable items={page.items} />}
  </QueryState>
);
```

Adding a mocked route means adding one entry to `routes` in `src/mocks/router.ts` with the backend's exact role set, plus a test in `src/mocks/__tests__/router.test.ts`.

## Codegen flags

`generate:api` uses two flags. `--empty-objects-unknown` makes Pydantic `dict[str, Any]` fields (`tls_fields`, `public_bundle`, graph `properties`) come out as `Record<string, unknown>` instead of an unusable `Record<string, never>`. `--default-non-nullable false` makes request fields that have server defaults (e.g. `max_depth`) optional. As a side effect, response fields with defaults are optional too, so handle them as possibly missing.

## Windows note

`npm test` runs Vitest through `scripts/vitest.mjs`, which upper-cases the drive letter. A lower-case `d:\` working directory (common in VS Code) otherwise makes Vitest load twice and fail every suite with "failed to find the current suite".

## Known gaps

Deferred issues (scope discovery, mock drift, contrast testing, and others) are tracked in [docs/gaps](../docs/gaps/README.md).

## Security rules

- Never put tokens, mail bodies, private keys or sensitive IDs in `localStorage`, URLs or `console.log`.
- Never use `dangerouslySetInnerHTML`; capture, finding and graph text is untrusted and rendered as plain text.
- Every status shows an icon and a text label, never colour alone. `null` scores are never charted as 0 or 100.
- Keep the MOCK MODE banner visible whenever fixtures are in use.
- Decrypted mail lives only in the reader component's state. It is dropped on close and unmount, and is never put in the query cache, a store or storage. Mail bridge URLs must be loopback (`assertLoopbackUrl`).
- Approvals bind the exact `plan_hash` the approver typed and checked. The server stays authoritative: a mismatch, expiry, denial or wrong role returns a 403 or 409, which is shown as "nothing was executed".
