# GAP-001: No way to discover an authorized `scope_id` for capture upload

- **Status:** Open
- **Severity:** Blocker (live mode)
- **Owner:** Dev 2 (models/migrations, seed data); Dev 1 (`captures.py` consumer)
- **Found:** 2026-12-17, Sprint 1 Block A (Dev 3)
- **Blocks:** Eval 1 checklist step 1, uploading `S01`/`S02` in live `/forensics`

## Context
`POST /api/v1/captures` requires the multipart field `scope_id` (a FK to `authorized_scopes.id`). Scope enforcement is a security invariant: captures and active probes must belong to a registered, authorized scope ([api.md](../specs/api.md), [forensics.md](../specs/forensics.md)).

## Impact
The React console can't obtain a valid `scope_id`:
- no `GET /scopes` endpoint exists in [openapi.json](../../contracts/openapi.json);
- [0001_initial_schema.py](../../backend/migrations/versions/0001_initial_schema.py) seeds no `authorized_scopes` rows.

In live mode every upload will fail (FK or validation error). Mock mode uses the synthetic `MOCK_SCOPE_ID` from `frontend/src/mocks/fixtures.ts`.

## Proposed fix (pick one; option A preferred)
- **A. Additive endpoint:** `GET /api/v1/scopes?limit=&cursor=` → `PaginatedResponse[ScopeSummary{id, name, kind, targets, created_at}]`, roles `analyst, auditor, admin`, tenant-scoped. The UI then offers a scope picker on upload.
- **B. Seeded lab scope:** seed one `authorized_scopes` row per lab tenant with a stable published UUID (e.g. in `.env.example` as `VITE_LAB_SCOPE_ID`). This is quicker but hard-codes an ID, and it's still needed alongside A for the demo seed.

## Acceptance
- The live `/forensics` upload succeeds for `tenant-a` with a scope picked or resolved in the UI.
- An upload with another tenant's `scope_id` returns 404 or 403, with no cross-tenant existence leak.
- If option A is chosen: the route appears in `contracts/openapi.json`, types are regenerated and a test is added.
