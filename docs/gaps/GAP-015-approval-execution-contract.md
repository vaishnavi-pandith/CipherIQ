# GAP-015: Approval and execution contract holes

- **Status:** Open (one part fixed in this branch, pending review)
- **Severity:** High
- **Owner:** Dev 2 (contract and routes), Dev 1 (review the `captures.py` change), Dev 3 (console)
- **Found:** 2026-12-17, Sprint 2
- **Blocks:** reliable approve → execute → verify in live mode

## Context and evidence
1. **No way to find an approval request ID.** `POST /approvals/{approval_id}` needs an ID, but `RemediationPlanResponse` has no `approval_id`, and there is no `GET /approvals`. The console uses `plan.approval_id` if the backend sends one, otherwise the plan ID (`approvalIdFor` in `RemediationPage.tsx`). The mock uses approval ID = plan ID.
2. **The approval record cannot be read back.** `execute` needs `approval_id`, and the console only has it in memory from the decision response. After a reload, the operator must paste it.
3. **No rollback endpoint.** policy.md requires reversible rollback of approved config changes, but API contract v1 has no route for it. The console shows a disabled "Roll back" button that names this gap.
4. **Operators could not poll the jobs they start.** `GET /jobs/{id}` allowed only `analyst`. **Fixed in this branch:** `backend/app/api/routes/captures.py` now allows `analyst` and `operator`. Tenant scoping is unchanged. This needs Dev 1's review, because the file is theirs.

## Proposed fix
- Add `approval_id` and `approval_status` to `RemediationPlanResponse`.
- Add `GET /approvals/{id}`, or a `GET /remediation/plans/{id}/approvals` list.
- Add `POST /remediation/plans/{id}/rollback`, which needs `plan_hash` and an approval, and runs only reversible actions.
- Regenerate `contracts/openapi.json` and `frontend/src/types/api.generated.ts`.

## Acceptance
The console reads `approval_id` from the plan, survives a reload between approval and execution, and a rollback journey test passes.
