# CipherIQ console (frontend)

React + Vite + TypeScript + Tailwind security console. It's owned by Dev 3; see [team-execution-plan](../docs/planning/team-execution-plan.md) and [frontend spec](../docs/specs/frontend.md).

## Run

```bash
npm ci
npm run dev                          # http://127.0.0.1:5173, mock mode by default
VITE_USE_MOCKS=false npm run dev     # live: proxies /api and /health to http://127.0.0.1:8000
npm test                             # Vitest + Testing Library + axe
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

### Page pattern (Block B)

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
