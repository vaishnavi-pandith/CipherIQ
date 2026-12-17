# GAP-014: Sprint 2 pages are verified in mock mode only

- **Status:** Open
- **Severity:** Blocker (Eval 2 live demo)
- **Owner:** Dev 2 (agent and gateway routes), Dev 1 (mail bridge), Dev 3 (flip to live and re-test)
- **Found:** 2026-12-17, Sprint 2
- **Blocks:** Eval 2 checklist steps 1–4 in live mode

## Context
`/agents`, `/remediation` and `/mail` are built against the typed contract and verified against the **labelled synthetic mocks** (`frontend/src/mocks/sprint2.ts`, `frontend/src/mocks/mailBridge.ts`).
- **What was run here:** 128 Vitest tests, including 16 page journeys with axe, and the 2 Sprint 2 Playwright journeys in Chromium.
- **Not run:** any of it against a real backend.
- **Backend state:** on `main`, `backend/app/api/routes/agents.py`, `remediation.py` and `verification.py` are still stubs. `GET /agents/runs/{id}` and `GET /remediation/plans/{id}` always return 404. The WebSocket sends only `ws.connected`.
- **Bridge state:** the local mail bridge does not exist yet (see [GAP-017](GAP-017-mail-bridge-not-implemented.md)).

## Impact
In live mode, these pages show their honest empty and error states (404, or "Local endpoint not reachable"), not the demo.

## Proposed fix
Dev 2 implements the routes to the shapes the mock already serves. The mock is a reference: event script, plan fields, gateway error codes `PLAN_HASH_MISMATCH`, `PLAN_EXPIRED`, `PLAN_DENIED`, `APPROVAL_INVALID`, `APPROVAL_ALREADY_DECIDED`, `SELF_APPROVAL_FORBIDDEN`, `IDEMPOTENCY_KEY_REUSED`, `RUN_ALREADY_TERMINAL`. Dev 1 implements the bridge to [contracts/endpoint-bridge.md](../../contracts/endpoint-bridge.md). Dev 3 then re-runs `e2e/sprint2.spec.ts` with `VITE_USE_MOCKS=false`.

## Acceptance
The Eval 2 checklist in [team-execution-plan.md](../planning/team-execution-plan.md) passes in live mode on a Docker machine.
