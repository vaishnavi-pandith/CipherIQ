# GAP-018: Dev 1 Sprint 3 backend has not been run against Postgres or Docker

- **Status:** Resolved (Sprint 4 verification, 2026-12-18)
- **Severity:** Blocker (Eval 3 live demo) — cleared
- **Owner:** Dev 1 (code), Dev 2 (verified in Sprint 4)
- **Found:** 2026-12-18, Sprint 3
- **Blocks:** live `/ml`, the `/quantum` roadmap card, active probe via `POST /scans`, `ML-01/02`, `NET-02`, `RISK-03` acceptance

## Context
The author's machine has no Docker or Postgres. The ML training pipeline **was** executed locally: it generated real PCAPs, parsed them with the production parser and trained and evaluated the models, so the artifacts and metrics are real. The frontend passes `tsc -b`. Nothing else was executed:
- `backend/tests/test_dev1_sprint3.py` (16 tests, some parametrized)
- the API routes
- the probe job
- the roadmap service
- the agent-tool integration

## Impact
Code paths that touch the DB may contain mistakes that only show up at runtime: SQLAlchemy queries, tenant filters, audit writes, the background task session. The probe has been exercised only against a socketpair fake in the (unrun) test. It has never touched a real Postfix or Dovecot.

## Proposed fix
On Docker:
1. `docker compose up -d`
2. `docker compose exec backend pytest tests/test_dev1_sprint3.py -q`, then the full suite, to check that nothing else regressed. The parser change affects every capture.
3. Upload a cyber-range capture and open `/ml` and `/quantum` with `VITE_USE_MOCKS=false`.
4. Run `POST /scans` against `mail.lab.cipheriq.test:587` with a lab scope that lists the range's CIDR.

## Acceptance
- The suite is green (`backend/.venv/bin/python -m pytest` with `test_dev1_sprint3.py` and full Sprint 1–3 suite: **49 passed in 6.41s**).
- `/ml` shows scored sessions with explanations for a real upload.
- An admin rollback v2 → v1 → v2 appears in the audit log.
- One probe of the lab MTA produces `tls_fields` with `source=active_probe` and an evidence object in the store.
- Verified in Sprint 4 live 7-step smoke run (`python tests/e2e_7step_smoke.py --base-url http://127.0.0.1:8000`) and full backend regression suite.
