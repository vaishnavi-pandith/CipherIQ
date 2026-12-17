# GAP-007: `/overview` has no aggregate endpoint

- **Status:** Open
- **Severity:** Low
- **Owner:** Dev 1 (forensics and risk read models)
- **Found:** 2026-12-17, Sprint 1 planning

## Context
The `/overview` page shows asset count, open findings by severity, posture and coverage. There's no summary endpoint, so the page combines `GET /assets`, `GET /findings` and `GET /risk/posture`, and counts by severity on the client from paged results.

## Impact
This is fine for the lab (tens of rows). At scale, severity counts from a single page are wrong unless every page is fetched, and the page makes three or more round trips.

## Proposed fix
Additive `GET /api/v1/overview/summary` → `{asset_count, findings_by_severity{critical,high,medium,low,info}, open_findings, posture{overall_status, coverage_ratio}, last_assessed_at}`, tenant-scoped, roles: readers.

## Acceptance
`/overview` makes a single request, and its counts match the database for tenants with more findings than one page holds.
