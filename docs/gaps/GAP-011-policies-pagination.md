# GAP-011: `GET /policies` has no filters or cursor params

- **Status:** Open
- **Severity:** Low
- **Owner:** Dev 2
- **Found:** 2026-12-17, Sprint 1 Block B

## Context
The Sprint 1 contract fixes added `limit`/`cursor` and filters to the forensics lists and `/identities`, but not to `/policies` (not blocking then). `usePolicies` (`frontend/src/api/hooks.ts`) reads one page and shows a truncation notice if `next_cursor` is set.

## Proposed fix
Add `status`, `subject`, `limit` (1–200) and `cursor` query params, matching the other list endpoints. Then switch `usePolicies` to the shared `listAll` helper.

## Acceptance
The params appear in `contracts/openapi.json`, there are backend tests for filters and paging, and the UI lists more than one page.
