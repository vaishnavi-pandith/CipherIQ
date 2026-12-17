# GAP-012: Console never run against the live backend in Docker

- **Status:** Open
- **Severity:** Blocker (Eval 1 live demo)
- **Owner:** Dev 2 (first review on a Docker-capable laptop); Dev 3
- **Found:** 2026-12-17, Sprint 1 Blocks B/C

## Context
Dev 3's machine has no Docker. What *was* run here: 79 Vitest unit, component and axe tests, plus 19 Playwright journeys and WCAG scans, all against the **labelled mock layer**, and 16 backend pytest tests. A one-off smoke test against `uvicorn` without a database confirmed the dev-token, `/findings` and `/graph/templates` path through the Vite proxy. **Not run:** `docker compose up`, Postgres/Neo4j-backed routes, real capture parsing, or the Docker frontend image (nginx, build args).

## What to check (see also the [Sprint 1 review notes](../reviews/2026-12-17-dev3-sprint1-console.md))
1. `docker compose up -d --build` builds the frontend image (`frontend/Dockerfile`, `.dockerignore`, `nginx.conf`, build args from `docker-compose.yml`).
2. With `VITE_USE_MOCKS=false`, every Sprint 1 page loads with no 501, CORS or 422 errors; the empty states render while the backend stubs return no data.
3. Once Dev 1 and Dev 2 land real data: S01/S02 upload (also needs [GAP-001](GAP-001-scope-discovery.md)), sessions, findings, posture, graph expansion ([GAP-010](GAP-010-graph-node-id-convention.md)).
4. CI (`.github/workflows/ci.yml`) is green on GitHub.

## Acceptance
The Eval 1 checklist in [team-execution-plan.md](../planning/team-execution-plan.md) passes in live mode on a Docker machine, and `npm run test:e2e` passes there too.
