# API and Event Contracts

This directory holds frozen service contracts exported from the backend:

- `openapi.json`: Generated from `backend/app/main.py` via `python infrastructure/scripts/export_openapi.py`.
- Frontend TypeScript types are generated into `frontend/src/types/api.generated.ts` via `npm run generate:api` inside `frontend/`.

Do not hand-edit `openapi.json`; regenerate it whenever backend schemas or routes change.

## Contract change log

### 2026-12-18 — Sprint 3 data plane, ML and roadmap (Dev 1, branch `ml/sprint3-anomaly-engine`)

Additive only. This was checked mechanically against the previous `openapi.json`: 7 operations were added, and no operation or schema was removed.

| Change | Path | Roles |
|---|---|---|
| Active model card (version, SHA-256, threshold, holdout metrics, limitations) | `GET /ml/model` | all readers |
| Registered versions | `GET /ml/models` | all readers |
| Activate or roll back a registered version; reason is 8–300 chars; audited as `ml.model_activated` | `POST /ml/models/{version}/activate` | admin |
| One session's verdict and explanation | `GET /sessions/{session_id}/anomaly` | analyst, auditor, admin |
| Ranked anomalies for a capture or tenant, with `verdict` filter | `GET /ml/anomalies` | analyst, auditor, admin |
| PSI drift against the training baseline | `GET /ml/drift` | analyst, auditor, admin |
| Phased, dependency-aware migration roadmap (RISK-03) | `GET /risk/roadmap` | viewer to admin, plus approver |

There are two behaviour changes with no schema change:
- **`POST /scans` now runs the probe.** Before, it only queued a job. It probes each asset (NET-02), refuses targets outside scope or on the never-probe list, and audits every request as `probe.requested`, `probe.completed` or `probe.refused`. Unknown profiles return 422 `PROBE_PROFILE_UNKNOWN`.
- **`tls_fields.flow_stats` is new metadata on every parsed session.** It contains timings, packet counts and TCP and TLS flags, never payload. IMAP and POP3 STARTTLS sessions are now labelled with the correct protocol.

`SessionAnomaly.verdict` is a closed enum: `anomalous`, `borderline`, `normal` or `insufficient_evidence`. A verdict never changes a risk score.

### 2026-12-17 — Sprint 2 console (Dev 3, branch `dev3/sprint2-agents-remediation-mail`)

- **New, proposed:** [endpoint-bridge.md](endpoint-bridge.md) is the contract for the local Alice/Bob mail bridge (`127.0.0.1:8101` and `:8102`). Dev 1 implements it, and the TS mirror is `frontend/src/types/bridge.ts`. It is not part of `openapi.json`, because the central API never handles mail content.
- **`openapi.json` is unchanged.** The console uses the existing agent, remediation, approval and verification routes. The gaps it found are in [GAP-015](../docs/gaps/GAP-015-approval-execution-contract.md) (approval ID discovery and rollback) and [GAP-016](../docs/gaps/GAP-016-agent-event-contract.md) (event enums and WebSocket auth).
- **RBAC change with no schema change:** `GET /jobs/{id}` now allows `operator` as well as `analyst`, so operators can follow the execution and verification jobs they start. This needs Dev 1's review.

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
