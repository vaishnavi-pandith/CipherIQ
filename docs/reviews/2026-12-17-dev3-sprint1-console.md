# Review notes: Dev 3 Sprint 1 (contracts, console Blocks A–C, CI)

> **Review status: NOT YET REVIEWED.** This was merged to `main` unreviewed at the author's request, so Dev 2 can pull and verify on a Docker-capable laptop. Treat it as unverified until this file says `Reviewed`.

- **Author:** Dev 3 · **Reviewer:** Dev 2 · **Date:** 2026-12-17
- **Branch:** `dev3/sprint1-console` (includes `dev3/sprint1-contract-gaps`)
- **Requirements touched:** `UI-01`, `UI-02`, `UI-06` (the tracker is not updated; statuses change only after review and live verification)

## What's in it

| Area | Summary | Key files |
|---|---|---|
| Contract fixes (touches Dev 1/Dev 2 files, additive only) | `GET /identities`, `GET /captures`, filters + cursors on `/findings`, `/sessions`, `/assets`, graph template enum + `GET /graph/templates` | `backend/app/api/routes/{captures,findings,sessions,identities,graph}.py`, `backend/app/schemas/graph.py`, `backend/tests/test_sprint1_contract_gaps.py` |
| Block A | Typed `openapi-fetch` client, in-memory dev-token auth, tenant-isolated cache, labelled mock layer, `QueryState`/`UnknownField`, Docker build args, nginx SPA config | `frontend/src/{api,stores,mocks,lib,components}` |
| Block B | Pages: `/overview`, `/assets`, `/forensics` (upload + pre-check + hash verification + job progress + timeline + session drawer), `/findings`, `/quantum` (Recharts, no fake scores), `/graph` (Cytoscape, bounded expansion, citations), `/keys` (fail-closed lookup), `/policies` | `frontend/src/pages/*`, `frontend/src/components/graph/*` |
| Block C | 79 Vitest tests (logic, pages, RBAC, tenant isolation, axe), 19 Playwright journeys + WCAG 2.1 AA scans, GitHub Actions CI | `frontend/src/**/__tests__`, `frontend/e2e/`, `frontend/playwright.config.ts`, `.github/workflows/ci.yml` |
| Docs | Gap register, frontend README, contract change log | `docs/gaps/`, `frontend/README.md`, `contracts/README.md` |

## What was tested, and where

| Check | Where | Result |
|---|---|---|
| Backend pytest (16 tests) | Dev 3 laptop, no DB | Pass |
| Vitest unit, component and axe (79 tests) | Dev 3 laptop, mock layer | Pass |
| Playwright e2e + WCAG 2.1 AA (19 tests, two full runs) | Dev 3 laptop, production build, mock mode | Pass |
| `tsc -b`, mock and live `vite build`, no mock code in live bundle | Dev 3 laptop | Pass |
| Proxy smoke test: dev-token, `/findings`, `/graph/templates` against `uvicorn` | Dev 3 laptop, no DB | Pass |
| `docker compose up`, Postgres/Neo4j-backed routes, frontend Docker image | **Not run (no Docker)** | ⚠ Unverified ([GAP-012](../gaps/GAP-012-live-mode-unverified.md)) |
| GitHub Actions CI | **Not yet run** | ⚠ Unverified |

## Found during the merge into `main`
- `main` already had Dev 1's (PR #3) and Dev 2's Sprint 1 backends. The merge was textually clean (no conflicts).
- **[GAP-013](../gaps/GAP-013-undeclared-backend-deps.md):** `cryptography` and `numpy` are imported on `main` but not declared in `backend/pyproject.toml`, so clean installs (Docker, CI) fail to import the app. **Dev 2 to fix first.** The CI backend job will be red until then.
- `contracts/openapi.json` on `main` was stale: Dev 2's new `GET /policies` params hadn't been exported. It was re-exported and the frontend types regenerated in the merge commit; `tsc -b` passes. Note `offset` vs `cursor` ([GAP-011](../gaps/GAP-011-policies-pagination.md)).
- After the merge the frontend was type-checked against the regenerated contract only. The Vitest and Playwright results above are from the branch, before merging.

## Reviewer checklist (Dev 2)

**Run it**
- [ ] Fix [GAP-013](../gaps/GAP-013-undeclared-backend-deps.md) (declare `cryptography` and `numpy`) so the backend installs cleanly.
- [ ] `git pull`, then `docker compose up -d --build`. The frontend image builds, and `http://127.0.0.1:5173/forensics` deep-links correctly (nginx SPA fallback).
- [ ] `cd frontend && npm ci && npm test && npm run test:e2e` pass on your machine.
- [ ] Live mode: `VITE_USE_MOCKS=false docker compose up -d --build frontend`. The header shows **LIVE MODE**, the token chip says `Signed in: analyst@tenant-a.local`, and each Sprint 1 page shows empty states (not errors) against the stubs.
- [ ] CI is green on GitHub (first run of `.github/workflows/ci.yml`).

**Your areas (contract stubs in files you own)**
- [ ] `identities.py` `GET /identities` and `graph.py` (template enum, `GET /graph/templates`, 422 on missing params or client `tenant_id`) are acceptable as the contract you'll implement ([GAP-002](../gaps/GAP-002-contract-stub-implementation.md)).
- [ ] Agree on graph node IDs and expansion params ([GAP-010](../gaps/GAP-010-graph-node-id-convention.md)) and scope discovery ([GAP-001](../gaps/GAP-001-scope-discovery.md)).
- [ ] Forward the forensics stub changes to Dev 1 (`captures.py`, `findings.py`, `sessions.py`).

**Security invariants**
- [ ] JWT is in memory only (`frontend/src/stores/authStore.ts`); there's no `localStorage`/`sessionStorage` use anywhere in `frontend/src`.
- [ ] No `dangerouslySetInnerHTML`; capture, finding, graph and citation text is rendered as plain text.
- [ ] Tenant/role switch clears the query cache, and query keys are tenant/role-scoped (`frontend/src/api/queryKeys.ts`).
- [ ] `null` scores and missing TLS fields render as **Unknown**, never 0, 100 or a pass (`QuantumPage.tsx`, `UnknownField.tsx`).
- [ ] The mock layer is build-time only and absent from the live bundle (`frontend/src/main.tsx`, CI step "Live build contains no mock fixtures").
- [ ] No private key fields are displayed on `/keys`; a revoked or missing recipient shows **held** (fail closed).

**Code quality**
- [ ] The mock RBAC role sets in `frontend/src/mocks/router.ts` match backend `require_roles(...)` ([GAP-004](../gaps/GAP-004-mock-contract-drift.md)).
- [ ] The codegen flags in `frontend/package.json` (`--empty-objects-unknown --default-non-nullable false`) are acceptable.

## Known gaps carried forward
See the [gap register](../gaps/README.md). The live-demo blockers are GAP-001, GAP-002 and GAP-012.
