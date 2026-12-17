# Known gaps register

Gaps found during implementation that are **deferred, not forgotten**. Each gap has a file `GAP-NNN-short-title.md` with its context, impact, evidence, proposed fix, owner and acceptance criteria. Gaps never mark a requirement verified. When one is resolved, set its status to `Resolved`, link the PR or commit and the test, and keep the file for history.

Severity: **Blocker** stops a demo or eval step in live mode. **High** risks wrong or unsafe output, or drift. **Medium** costs time or confidence. **Low** is hygiene.

| ID | Title | Severity | Owner | Blocks | Status |
|---|---|---|---|---|---|
| [GAP-001](GAP-001-scope-discovery.md) | No way to discover an authorized `scope_id` for capture upload | Blocker | Dev 2 + Dev 1 | Eval 1 step 1 (live `/forensics` upload) | Open |
| [GAP-002](GAP-002-contract-stub-implementation.md) | Sprint 1 contract additions are still stubs in Dev 1/Dev 2 routes | Blocker | Dev 1 + Dev 2 | Live `/forensics`, `/findings`, `/keys`, `/graph` | Open |
| [GAP-003](GAP-003-unknown-field-reasons.md) | No per-field reason for unknown `tls_fields` values | High | Dev 1 (+ Dev 3 UI) | `UI-01` evidence quality | Open |
| [GAP-004](GAP-004-mock-contract-drift.md) | Mock RBAC role sets and graph template catalogue are hand-copied from the backend | High | Dev 3 | Mock/live parity | Open |
| [GAP-005](GAP-005-color-contrast-untested.md) | Colour contrast is not verified by automated accessibility tests | Medium | Dev 3 | `UI-06` acceptance | Resolved (Playwright + axe, pending review) |
| [GAP-006](GAP-006-optional-response-defaults.md) | Response fields with server defaults are optional in generated TS types | Low | Dev 2 (+ Dev 3 codegen) | none (type precision) | Open |
| [GAP-007](GAP-007-overview-aggregate-endpoint.md) | `/overview` has no aggregate endpoint; composed from 3+ list calls | Low | Dev 1 | none (performance at scale) | Open |
| [GAP-008](GAP-008-build-artifact-tracked.md) | `frontend/tsconfig.tsbuildinfo` build artifact is tracked in git | Low | Dev 3 | none (noisy diffs) | Open |
| [GAP-009](GAP-009-esbuild-install-script.md) | npm blocks the esbuild postinstall script (`allowScripts`) | Low | Dev 3 | none today | Open |
| [GAP-010](GAP-010-graph-node-id-convention.md) | Graph node ID format and expansion params are not in the contract | High | Dev 2 (+ Dev 3) | `/graph` one-hop expansion in live mode | Open |
| [GAP-011](GAP-011-policies-pagination.md) | `GET /policies` pages by `offset`, not `cursor` like the other lists | Low | Dev 2 | none (lab-sized lists) | Partially resolved |
| [GAP-013](GAP-013-undeclared-backend-deps.md) | `cryptography` and `numpy` are imported but not declared in `backend/pyproject.toml` | Blocker | Dev 2 | clean installs: Docker backend image, CI backend job |  Open |
| [GAP-012](GAP-012-live-mode-unverified.md) | Console never run against the live backend in Docker | Blocker | Dev 2 (review) + Dev 3 | Eval 1 live demo | Open |
| [GAP-014](GAP-014-sprint2-pages-mock-only.md) | Sprint 2 pages (`/agents`, `/remediation`, `/mail`) verified in mock mode only | Blocker | Dev 2 + Dev 1 + Dev 3 | Eval 2 live demo | Open |
| [GAP-015](GAP-015-approval-execution-contract.md) | Approval ID discovery, approval readback and rollback missing from the contract | High | Dev 2 (+ Dev 1 review) | approve → execute after reload; rollback | Open (jobs role fixed, pending review) |
| [GAP-016](GAP-016-agent-event-contract.md) | Agent event fields are free strings; WebSocket token sent in the URL | High | Dev 2 (+ Dev 3) | reliable live agent graph | Open |
| [GAP-017](GAP-017-mail-bridge-not-implemented.md) | Local mail bridge contract proposed, not implemented | Blocker | Dev 1 (+ Dev 3) | live `/mail`, S08/S09 | Open |
| [GAP-018](GAP-018-dev1-sprint3-unexecuted.md) | Dev 1 Sprint 3 backend (ML API, probe, roadmap) not run against Postgres/Docker | Blocker | Dev 1 + Dev 2 (review) | Eval 3 live `/ml`, probe, roadmap | Open |
| [GAP-019](GAP-019-crypto-benchmark-not-run.md) | Crypto/mail overhead benchmark written but not run (needs liboqs) | High | Dev 1 | `QA-02` crypto numbers | Open |

## Adding a gap

Copy the section layout of an existing file: **Status, Severity, Owner, Found, Blocks**, then *Context*, *Impact*, *Evidence*, *Proposed fix*, *Acceptance*. Use the next free number and add a row above. Do not record secrets, real captures or mail content.
