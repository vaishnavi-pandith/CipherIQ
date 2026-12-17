# GAP-006: Response fields with server defaults are optional in generated types

- **Status:** Open
- **Severity:** Low
- **Owner:** Dev 2 (FastAPI schema generation); Dev 3 (codegen flags)
- **Found:** 2026-12-17, Sprint 1 Block A

## Context
`npm run generate:api` uses `--default-non-nullable false`, so request fields with defaults (e.g. `GraphQueryRequest.max_depth`) are optional, which is correct. FastAPI doesn't list *response* fields with defaults as `required` in the exported schema, so they also come out optional, e.g. `DevTokenResponse.token_type`, `CaptureAcceptedResponse.status`, `JobAcceptedResponse.status`.

## Impact
The UI must handle "possibly missing" values the server always sends. That's an annoyance, not a bug.

## Proposed fix
Make the exported OpenAPI mark always-present response fields as required: use `Field(...)` without a default on response models, or export with separate input and output schemas and confirm `required` lists. Then regenerate the types.

## Acceptance
Fields the response models always populate are non-optional in `api.generated.ts`, while request defaults stay optional.
