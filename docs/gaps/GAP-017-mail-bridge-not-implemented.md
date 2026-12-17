# GAP-017: The local mail bridge contract is proposed but not implemented

- **Status:** Open
- **Severity:** Blocker (Eval 2 steps 3–4)
- **Owner:** Dev 1 (bridge in `endpoint/`), Dev 3 (contract and console)
- **Found:** 2026-12-17, Sprint 2
- **Blocks:** live `/mail` round trip, S08 and S09 demos

## Context
Open question O3 is resolved as follows: the browser talks directly to the loopback endpoint bridges (`127.0.0.1:8101` for Alice, `:8102` for Bob). Dev 3 wrote [contracts/endpoint-bridge.md](../../contracts/endpoint-bridge.md), covering the routes, the session header, the CORS allowlist, and the fail-closed and relay-evidence rules. The console is built and tested against a synthetic in-browser bridge. `endpoint/smtp_proxy`, `imap_adapter` and the HTTP bridge are still empty packages on `main`.

## Impact
In live mode `/mail` shows "Local endpoint not reachable". By design, mail is never routed through the central API as a fallback.

## Docker note
The browser must reach the bridges on the **host** loopback. The endpoint containers therefore need to publish `127.0.0.1:8101:8101` and `127.0.0.1:8102:8102` in `cyber-range/docker-compose.lab.yml`, and allow the origin `http://127.0.0.1:5173`.

## Acceptance
`e2e/sprint2.spec.ts` (the mail journey) passes with `VITE_USE_MOCKS=false` against the real bridges. The relay-evidence route searches the actual Dovecot copy.
