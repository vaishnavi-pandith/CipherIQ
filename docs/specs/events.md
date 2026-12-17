# Events, workers and live updates

Use durable PostgreSQL outbox for domain changes, Celery/Redis for task execution and ephemeral notifications, and WebSocket delivery to React. Delivery is at-least-once, consumers idempotent; events are not an authorization mechanism. Persist state before publishing; retry failed projection with backoff/dead-letter handling. Do not depend on Redis pub/sub for durable replay.

Envelope: `event_id`, `schema_version`, `type`, `tenant_id`, `aggregate_id`, `revision`, `occurred_at`, `correlation_id`, `actor_id`, `payload`. Validate schema, reject unknown versions into quarantine. Each run event has monotonically increasing `seq`, UI reconnects with last seq via REST and deduplicates. WebSocket authenticates run/tenant and closes on expired access. Redact tool args/results before event persistence; never include secrets or chain-of-thought.

| Event | Producer → consumer |
|---|---|
| capture.accepted / capture.parsed / capture.failed | API/worker → job UI, graph projection |
| session.observed / finding.created / finding.updated | audit/rules → graph, risk, optional scoped agent trigger |
| risk.assessed / anomaly.flagged | risk/ML → graph, UI |
| identity.enrolled / key.rotated / key.revoked | key directory → graph, endpoint policy update |
| policy.activated | policy service → endpoints, graph |
| agent.started / agent.stage_changed / agent.tool_called / agent.tool_result | supervisor → run event store/UI |
| approval.requested / approval.decided / approval.expired | policy → supervisor, UI |
| action.started / action.finished / action.failed | executor → verifier, UI |
| verification.completed | verifier → risk, graph, agent |
| message.protected / message.verified / message.held / message.failed | authenticated endpoint → metadata UI, verifier |
| advisory.validated | knowledge curator → graph, threat agent |
| report.ready / report.failed | worker → UI |

Event ordering per aggregate/version, stale events ignored/reconciled; idempotency stored durable. No automatic scan/mutation from unvalidated advisory or LLM output. Concurrency and retry budgets per tenant; worker timeout and dead letter queue. Measure outbox lag, job age, failed/retried actions and WebSocket reconnects.
