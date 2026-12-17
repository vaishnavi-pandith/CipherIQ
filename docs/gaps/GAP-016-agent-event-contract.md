# GAP-016: Agent event fields are free strings; the WebSocket token travels in the URL

- **Status:** Open
- **Severity:** High
- **Owner:** Dev 2 (+ Dev 3)
- **Found:** 2026-12-17, Sprint 2
- **Blocks:** reliable live agent graph

## Context
In the OpenAPI contract, `AgentEventResponse.agent_name`, `event_type` and `status` are plain `str`. The console normalises the names: `normalizeAgentName` accepts "Risk Intelligence", "risk-intelligence" and "RiskIntelligenceAgent". Names it does not recognise are shown only in the feed and are never merged into a graph node, but a typo on the backend would leave a node idle.

Browsers cannot set `Authorization` on a WebSocket, so the console sends the token as `?token=`. The backend accepts this, but URLs can end up in proxy and access logs.

## Proposed fix
1. Make `agent_name`, `event_type` and `status` `Literal` enums in `backend/app/schemas/agents.py`, matching docs/specs/agents.md and events.md, and regenerate the types.
2. Have the WebSocket send `AgentEventResponse` frames, either bare or as `{type, payload}`; the console accepts both. Keep `seq` contiguous per run.
3. Replace `?token=` with a single-use, 30-second WebSocket ticket from `POST /agents/runs/{id}/stream-ticket`, or authenticate with the first message after connecting.

## Acceptance
The generated types carry the enums. A live run lights all 7 nodes. Access logs contain no bearer token.
