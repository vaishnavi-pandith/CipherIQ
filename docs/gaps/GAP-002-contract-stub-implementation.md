# GAP-002: Sprint 1 contract additions are still stubs

- **Status:** Open
- **Severity:** Blocker (live mode)
- **Owner:** Dev 1 (forensics routes), Dev 2 (identities and graph routes)
- **Found:** 2026-12-17, commit `1990ae4` (`dev3/sprint1-contract-gaps`)
- **Blocks:** live data for `/forensics`, `/findings`, `/overview`, `/keys`, `/graph`

## Context
To unblock the console, Dev 3 added **additive** contract stubs inside files owned by Dev 1 and Dev 2. The stubs return empty pages or validated empty results; the filters and cursors are accepted but ignored. See the change log in [contracts/README.md](../../contracts/README.md).

## What each owner must implement

| Route | Owner | Required behaviour |
|---|---|---|
| `GET /findings` | Dev 1 | Filters `severity, status, category, rule_id, asset_id, session_id, capture_id` (capture via session join), ANDed; sorted by `observed_at` desc then `id`; opaque cursor; tenant scope from the token |
| `GET /sessions` | Dev 1 | Filters `capture_id, asset_id, protocol, visibility`; sorted by `observed_at` asc then `id` (timeline order) |
| `GET /assets` | Dev 1 | Filters `kind, criticality`; stable sort |
| `GET /captures` | Dev 1 | Filters `status, scope_id`; metadata only, never packet payloads |
| `GET /identities` | Dev 2 | Filters `status`, `email` (prefix); public bundles and fingerprints only, never private material |
| `POST /graph/query` | Dev 2 | Map each `GraphTemplateId` to a parameterized, `$tenant_id`-scoped Cypher template with depth ≤ 3 and a result cap |
| `GET /graph/templates` | Dev 2 | Keep the catalogue in sync with the real templates |

## Acceptance
- Each route returns real tenant-scoped rows. Tests cover every filter, cursor paging (no duplicates or skips), and cross-tenant isolation (`S13`).
- The tests in `backend/tests/test_sprint1_contract_gaps.py` still pass.
- The response shapes are unchanged, so no frontend change is needed.
