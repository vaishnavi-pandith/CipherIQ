# M12 — React product experience

React + Vite + TypeScript, React Router, Tailwind/shadcn/ui, Zustand for local UI state, TanStack Query for server state, React Flow for agent runs, Cytoscape.js for dependency graph, Recharts for analytics. Use typed OpenAPI client; backend authorization authoritative. Never store private keys or decrypted mail in dashboard state, browser localStorage, telemetry or crash analytics. Secure mail view uses trusted local endpoint integration, not central API plaintext.

| Route/page | Main functions | Acceptance |
|---|---|---|
| /overview | assets, open findings, posture/coverage, trends, recent agent runs | real API, empty/loading/error states |
| /assets | inventory, dependencies, scope and filters | drill to sessions and evidence |
| /forensics | upload, job status, session timeline, protocol/TLS detail | unknown fields labelled, evidence refs |
| /findings | severity/status/filters, rule and evidence, recommendations | inspect and initiate investigation |
| /quantum | dimensional readiness, HNDL, migration phases | explain assumptions and residuals |
| /graph | search nodes, dependency paths, citations, filters | bounded expansion and tenant isolation |
| /agents | start run, execution graph, tool events, status, cancel | actual persisted events and reconnect |
| /remediation | proposed actions, preconditions, approval, verify/rollback | exact plan and policy visibility |
| /mail | compose/retrieve protected mail via local adapter | trust/capability, hold/fail status, safe render |
| /keys | public fingerprints, enrollment, rotate/revoke | no private keys; RBAC |
| /policies | versioning, exceptions, approval settings | deny/compatibility preview |
| /reports | generate, download and evidence drilldown | artifact hash and provenance |
| /admin | org users, scopes, integrations, health | role checks, audit logs |

Navigation responsive desktop-first security console, accessible contrast, keyboard and focus, tables as alternative to graphs. Use status enums with labels and icons, not color only. Differentiate historical vs current observations and demo/synthetic vs live mode. Display `unknown`, `partial`, `failed` as distinct states; never show 100% from missing evidence. Agent trace includes concise rationale and actual tool results, not internal reasoning. Protect sensitive identifiers from URL/logging; no unsafe HTML. Test via Playwright journeys including denial, API failure, role restrictions, reconnection and graph limits.
