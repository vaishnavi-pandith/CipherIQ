# Review notes: Dev 3 Sprint 2 (`/agents`, `/remediation`, `/mail`)

> **Review status: NOT YET REVIEWED.** Treat this as unverified until this file says `Reviewed`. Dev 2 should verify it on a Docker-capable laptop.

- **Author:** Dev 3 · **Reviewer:** Dev 2 (Dev 1 for `captures.py` and the bridge contract) · **Date:** 2026-12-17
- **Branch:** `dev3/sprint2-agents-remediation-mail`
- **Requirements touched:** `UI-03`, `UI-04`, `UI-05` (the tracker is not updated)

## What's in it

| Area | Summary | Key files |
|---|---|---|
| `/agents` | Start, React Flow graph with a role table, stage tracker, redacted feed, cancel, plan link. REST replay plus WebSocket stream with de-duplication by `seq`, gap refill and reconnect. | `pages/AgentsPage.tsx`, `lib/agentStream.ts`, `lib/agents.ts`, `components/agents/*` |
| `/remediation` | Exact plan, before/after diff, `plan_hash` banner, expiry, approval that requires typing the hash prefix, deny, operator execute, independent verification. Rollback disabled (GAP-015). | `pages/RemediationPage.tsx`, `lib/planDiff.ts`, `components/ActionError.tsx` |
| `/mail` | Alice/Bob through the loopback-only bridge client: compose, BCC, attachments, key preflight, held S09, text-only reader, relay evidence, S08 tamper/replay | `pages/MailPage.tsx`, `lib/mailBridge.ts`, `lib/bridgeRegistry.ts`, `types/bridge.ts` |
| Contract | Proposed local bridge contract for Dev 1 | `contracts/endpoint-bridge.md` |
| Mocks | Synthetic agent run, approval/execution gateway, mail bridge (no cryptography); jobs generalised | `mocks/sprint2.ts`, `mocks/mailBridge.ts`, `mocks/http.ts`, `mocks/router.ts` |
| Backend (Dev 1's file) | `GET /jobs/{id}` now allows `operator` as well as `analyst` | `backend/app/api/routes/captures.py` |
| Contrast fix (existing pages) | `HashText` and the `/quantum` phase chip changed from `#0A66FF` to `#0047B3` on light blue (they failed the WCAG scan after the redesign) | `components/HashText.tsx`, `pages/QuantumPage.tsx` |
| Docs | GAP-014..017, frontend README, contracts change log, `.env.example` | `docs/gaps/`, `frontend/README.md`, `contracts/README.md` |

## What was tested, and where

| Check | Where | Result |
|---|---|---|
| `tsc -b` | Dev 3 laptop | Pass |
| Vitest (128 tests: 79 existing + 49 new, including axe) | Dev 3 laptop, mock layer | Pass |
| Playwright `e2e/sprint2.spec.ts` (2 journeys + WCAG) | Dev 3 laptop, production build, mock mode | Pass |
| Playwright `e2e/sprint1.spec.ts` | Dev 3 laptop | 16/19 before the contrast fix; the 3 a11y scans pass after it. The full Sprint 1 run was not repeated after the fix. |
| Live `vite build` contains no mock code | Dev 3 laptop | Pass |
| Backend pytest | Dev 3 laptop, no DB | **24 passed, 4 failed, 1 error.** Not investigated. They are probably DB/Neo4j-dependent and unrelated to the one-line `captures.py` role change, but **not confirmed**. |
| Anything against the live backend or a real bridge | **Not run** | ⚠ [GAP-014](../gaps/GAP-014-sprint2-pages-mock-only.md), [GAP-017](../gaps/GAP-017-mail-bridge-not-implemented.md) |

## Reviewer checklist
1. Is the `captures.py` role change acceptable (Dev 1)? Do the 4 failing backend tests also fail on `main`?
2. Does the bridge contract fit Dev 1's endpoint design (ports, session header, CORS, lab routes)?
3. Do Dev 2's real agent, plan and approval payloads match the mock shapes? See GAP-015 and GAP-016.
4. With `VITE_USE_MOCKS=false`, the three pages show honest empty and error states, with no crashes.
