# GAP-010: Graph node ID format and expansion params are not in the contract

- **Status:** Open
- **Severity:** High (live `/graph` expansion may silently find nothing)
- **Owner:** Dev 2 (graph projector and templates); Dev 3 (UI mapping)
- **Found:** 2026-12-17, Sprint 1 Block B

## Context
`GraphNode` is `{id, labels, properties}` with free-form `id` and `properties`. The `/graph` explorer expands a node one hop by choosing a template from its label (`frontend/src/components/graph/graphModel.ts`, `EXPANSIONS`):

| Label | Template | Param |
|---|---|---|
| Asset | `asset_exposure_paths` | `asset_id` |
| NetworkSession | `session_crypto_profile` | `session_id` |
| CryptoAlgorithm | `algorithm_standards` | `algorithm_id` |
| Finding | `finding_evidence` | `finding_id` |

The param value is taken from `properties[<param>]` when present, else from the node ID after a `type:` prefix (e.g. `alg:X25519` → `X25519`). The mock fixtures use that `type:value` ID convention, but nothing in the contract guarantees it. Display names come from `properties.name`.

## Impact
If the live projector uses different IDs (e.g. Neo4j element IDs) or omits the param properties, expansion sends wrong params and returns no neighbours. Nodes without `properties.name` render their raw ID.

## Proposed fix
Document in [graphrag.md](../specs/graphrag.md) and enforce in the projector: each returned node carries `properties.name` (display) and its template param (`asset_id`, `session_id`, `algorithm_id`, `finding_id`) as a property. Alternatively, adopt `type:value` IDs officially. Add a backend test asserting both.

## Acceptance
In live mode, expanding Asset, NetworkSession, CryptoAlgorithm and Finding nodes each returns neighbours, and every node shows a human-readable name.
