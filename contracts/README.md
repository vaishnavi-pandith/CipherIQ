# API and Event Contracts

This directory holds frozen service contracts exported from the backend:

- `openapi.json`: Generated from `backend/app/main.py` via `python infrastructure/scripts/export_openapi.py`.
- Frontend TypeScript types are generated into `frontend/src/types/api.generated.ts` via `npm run generate:api` inside `frontend/`.

Do not hand-edit `openapi.json`; regenerate it whenever backend schemas or routes change.

## Contract change log

### 2026-12-17 — Sprint 1 contract gaps (Dev 3, branch `dev3/sprint1-contract-gaps`)

Additive only: no existing field, path or response shape was removed or renamed. The React console needed these for Sprint 1 pages (`UI-01`, `UI-02`). The stubs return empty or validated responses; **route owners implement the real behaviour**.

| Change | Path | Owner implementing | Needed by |
|---|---|---|---|
| New list endpoint (public bundles only) | `GET /identities` | Dev 2 | `/keys` |
| New list endpoint (metadata only) | `GET /captures` | Dev 1 | `/forensics` upload history |
| Filters + `limit`/`cursor` | `GET /findings`, `GET /sessions`, `GET /assets` | Dev 1 | `/findings`, `/forensics`, `/overview` |
| `template_id` becomes a closed enum, plus a catalogue endpoint; required-param and tenant-param validation | `POST /graph/query`, `GET /graph/templates` | Dev 2 | `/graph` |

Regenerate after any route or schema change:

```bash
backend/.venv/Scripts/python infrastructure/scripts/export_openapi.py   # or: python infrastructure/scripts/export_openapi.py
cd frontend && npm run generate:api
```

The tests are in `backend/tests/test_sprint1_contract_gaps.py`.

### Open contract gaps

Tracked in the [known gaps register](../docs/gaps/README.md), in particular [GAP-001](../docs/gaps/GAP-001-scope-discovery.md) (scope discovery for capture upload), [GAP-002](../docs/gaps/GAP-002-contract-stub-implementation.md) (owners implementing the Sprint 1 stubs), [GAP-003](../docs/gaps/GAP-003-unknown-field-reasons.md) (unknown-field reasons) and [GAP-006](../docs/gaps/GAP-006-optional-response-defaults.md) (optional response defaults).

`generate:api` now runs with `--empty-objects-unknown --default-non-nullable false`; see [frontend/README.md](../frontend/README.md#codegen-flags).
