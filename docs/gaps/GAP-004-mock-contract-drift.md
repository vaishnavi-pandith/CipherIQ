# GAP-004: Mock RBAC and graph catalogue are hand-copied from the backend

- **Status:** Open
- **Severity:** High (mock/live parity)
- **Owner:** Dev 3
- **Found:** 2026-12-17, Sprint 1 Block A
- **Blocks:** confidence that mock-mode demos match live behaviour

## Context
`frontend/src/mocks/router.ts` duplicates two things by hand:
1. **RBAC role sets** for each route, copied from the backend's `require_roles(...)`. Note that roles are exact sets: `admin` is *not* implicitly allowed on `/sessions`.
2. **`GRAPH_TEMPLATES`**, copied from `GRAPH_TEMPLATE_CATALOGUE` in `backend/app/api/routes/graph.py`.

The generated types catch shape drift, but nothing catches a role or catalogue change.

## Impact
A backend RBAC change (e.g. letting `auditor` read sessions) would make mock mode show a 403 that live mode doesn't, or the reverse. That misleads demos and the role-denial tests.

## Proposed fix
- Add a backend export script (next to `infrastructure/scripts/export_openapi.py`) that writes `contracts/rbac.json` (`{"GET /api/v1/sessions": ["analyst"], ...}`, built by inspecting route dependencies) and `contracts/graph-templates.json`.
- The mock router imports both JSON files instead of hard-coding them. A CI check fails if the exports are stale.

## Acceptance
- No role list or template list is hand-written in `src/mocks/`.
- Changing a backend role set without re-exporting fails CI.
