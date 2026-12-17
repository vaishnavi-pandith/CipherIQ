# M08 — LangGraph multi-agent orchestration

## Roles (all six required)

| Agent | Tools / responsibilities | Outputs |
|---|---|---|
| Reconnaissance | scoped captures/probes, session and inventory queries | observed assets, evidence and gaps |
| Risk Intelligence | deterministic scorer, ML anomaly, graph exposure paths | ranked findings, lifetime assumptions |
| Remediation | graph prerequisite retrieval, policy preview, compatibility | typed proposed plan; never direct mutation |
| Verification | independent test request, evidence comparison | verified/failed/partial/unknown results |
| Compliance | curated standards retrieval and applicability | sourced mappings, no certification claims |
| Threat Intelligence | allowlisted advisory ingestion and impact graph queries | matched candidate affected assets, reassessment request |

Supervisor selects role/tool based on objective, evidence gaps and workflow state. Gemini or Claude via adapter with structured Pydantic outputs; pin model versions and record provider/model, prompts version and budgets. Support start from operator, new finding, approved scheduled scan or validated advisory event; deduplicate triggers and respect tenant scope. Agents reason about evidence but deterministic tools establish facts. No hidden chain-of-thought logging; record concise decision rationale, tool inputs/outputs (redacted), evidence IDs and status.

## State machine

```mermaid
stateDiagram-v2
  [*] --> Investigating
  Investigating --> Assessing
  Assessing --> Planning
  Planning --> AwaitingApproval
  Planning --> Executing: preauthorized exact policy
  AwaitingApproval --> Executing: approved exact plan
  AwaitingApproval --> Cancelled: denied or expired
  Executing --> Verifying
  Executing --> Escalated: failed unsafe to retry
  Verifying --> Completed: verified
  Verifying --> Investigating: bounded retry
  Verifying --> Escalated: partial or retry limit
  Completed --> [*]
  Cancelled --> [*]
  Escalated --> [*]
```

State fields: run_id, tenant_id, actor_id, objective, target_scope, stage, findings/evidence IDs, plan_id/hash, policy version, approval ID/expiry, action receipts, verification results, retry budget, token/tool/time budget, checkpoint revision, error and timestamps. Persist LangGraph checkpoint in PostgreSQL-backed storage; Redis for transient distribution. Initial lab limits 20 tool calls, 2 verification retries, 5 minutes active runtime excluding approval wait; configurable. Cancel and resume only authorized; expiry must revalidate plan. Idempotent side effects outside replay-prone graph nodes, action ledger with deterministic idempotency key.

## Tool contract

Each tool has explicit schema, read/write classification, required role and scope; runtime injects tenant/actor, never model-supplied authority. Return structured evidence or typed failure. Tool gateway enforces timeouts, target allowlist, argument validation, output redaction, no arbitrary shell/network/Cypher. Write requests go through [policy](policy.md). Agent cannot access private keys, mail content, secrets, raw PCAP, unrestricted external URLs or direct server settings. Retrieved text is untrusted and cannot alter system policy. On model unavailability, deterministic audit and mail policy remain operational, agent run paused/failed visibly. Human approvals bind exact plan hash, actor, tenant, expiry and current state. Publish events per [events](events.md).

Acceptance: all six roles independently tested and visible in a full run; graph-grounded tool selection, approval/denial, checkpoint resume, stale plan, retry cap, prompt injection, tool errors and tenant isolation verified.
