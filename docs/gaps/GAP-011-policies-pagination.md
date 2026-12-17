# GAP-011: `GET /policies` has no filters or cursor params

- **Status:** Partially resolved: filters added on `main` by Dev 2; paging param naming differs
- **Severity:** Low
- **Owner:** Dev 2
- **Found:** 2026-12-17, Sprint 1 Block B

## Context
The Sprint 1 contract fixes added `limit`/`cursor` and filters to the forensics lists and `/identities`, but not to `/policies` (not blocking then). `usePolicies` (`frontend/src/api/hooks.ts`) reads one page and shows a truncation notice if `next_cursor` is set.

## Update (merge of 2026-12-17)
Dev 2 added `status`, `subject`, `limit` and **`offset`** to `GET /policies`, and the contract was re-exported in the merge. Every other list endpoint uses an opaque **`cursor`** with `next_cursor` (see [api.md](../specs/api.md)), so `offset` is inconsistent: the client walks pages with `next_cursor`, not offsets.

## Proposed fix
Rename `offset` to `cursor` (accepting the opaque `next_cursor` value), matching the other list endpoints. Then switch `usePolicies` to the shared `listAll` helper.

## Acceptance
The params appear in `contracts/openapi.json`, there are backend tests for filters and paging, and the UI lists more than one page.
