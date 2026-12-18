/**
 * SYNTHETIC Sprint 2 mock: agent runs, remediation plans, approval & execution gateway, verification.
 *
 * - No LLM is called. A fixed script of redacted events is revealed over time, so the live graph,
 *   REST replay and reconnect paths can be exercised offline.
 * - Role sets mirror backend `require_roles(...)` in agents.py / remediation.py / verification.py.
 * - The gateway enforces the same invariants the console must show: approvals bind the exact
 *   plan_hash, expired/denied/mismatched plans never execute, mutations honour Idempotency-Key.
 */
import type { Schemas } from "@/api/client";
import type { AgentEvent } from "@/lib/agents";
import type { TenantFixtures } from "./fixtures";
import { canonicalJson, errorResponse, json, sha256Text, type Ctx, type JobRecord, type Route } from "./http";

type Plan = Schemas["RemediationPlanResponse"];
type Approval = Schemas["ApprovalRecordResponse"];
type Verification = Schemas["VerificationResultResponse"];

interface Scripted {
  ev: Omit<AgentEvent, "seq" | "created_at">;
  /** Run stage entered at this event (supervisor transitions). */
  stage?: string;
  /** The plan becomes listed on the run from this event on. */
  revealsPlan?: boolean;
}

interface MockRun {
  id: string;
  tenant: string;
  objective: string;
  scopeId: string;
  targetAssetIds: string[];
  createdAt: number;
  script: Scripted[];
  appended: { ev: AgentEvent; stage?: string }[];
  /** Number of scripted events frozen as visible (set on cancel/approval); null = time-based. */
  frozenVisible: number | null;
  statusOverride: string | null;
  planId: string;
}

interface MockPlan {
  plan: Plan;
  tenant: string;
  runId: string | null;
  createdBy: string;
  approvals: Approval[];
  actionId: string | null;
  executionJobId: string | null;
  executed: boolean;
}

const RUN_ROLES = ["analyst"] as const;
const PLAN_VIEWERS = ["operator", "approver"] as const;
const VERIFICATION_READERS = ["viewer", "analyst", "operator", "approver", "auditor", "admin"] as const;
const PLAN_TTL_MS = 30 * 60_000;

const actorOf = (ctx: Pick<Ctx, "role" | "tenant">) => `${ctx.role}@${ctx.tenant}.local`;
const isUuidish = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f-]{8,}$/i.test(v);

function hostnames(db: TenantFixtures, assetIds: string[]): string[] {
  return assetIds.map((id) => db.assets.find((a) => a.id === id)?.hostname ?? id);
}

/** Findings the remediation targets: classical key exchange on the target assets (fallback: any open). */
function targetFindings(db: TenantFixtures, assetIds: string[]): string[] {
  const onTargets = db.findings.filter((f) => f.asset_id && assetIds.includes(f.asset_id) && f.status === "open");
  const kex = onTargets.filter((f) => f.rule_id === "KEX_CLASSICAL");
  return (kex.length ? kex : onTargets).map((f) => f.id);
}

async function buildPlan(tenant: string, targetAssetIds: string[], findingIds: string[], db: TenantFixtures): Promise<Plan> {
  const hosts = hostnames(db, targetAssetIds);
  const actions: Record<string, unknown>[] = [
    {
      action: "enable_message_policy",
      target_asset_ids: targetAssetIds,
      arguments: { profile: "HYBRID_PQC_V1", policy_name: "Require HYBRID_PQC_V1 for confidential mail", scope: "enrolled lab endpoints" },
      preconditions: [
        "Endpoints for alice@ and bob@ are enrolled with an active HYBRID_PQC_V1 bundle",
        "Current endpoint policy version is 3 (snapshot unchanged since planning)",
      ],
      before: { required_profile: null, legacy_fallback: "allowed", endpoint_policy_version: 3 },
      after: { required_profile: "HYBRID_PQC_V1", legacy_fallback: "hold", endpoint_policy_version: 4 },
      reversible: true,
      rollback: "Re-activate endpoint policy version 3",
    },
  ];
  const expected_effects = [
    "Confidential mail from enrolled endpoints is protected end-to-end with HYBRID_PQC_V1 (ML-KEM-768 + X25519, ML-DSA-65).",
    "Recipients without an active key are held with an explicit reason, never silently downgraded.",
    `Residual risk: transport key exchange on ${hosts.join(", ")} stays classical (KEX_CLASSICAL remains open); this plan is message-level only.`,
  ];
  const expires_at = new Date(Date.now() + PLAN_TTL_MS).toISOString();
  const policy_version = 3;
  const plan_hash = await sha256Text(
    canonicalJson({ tenant, target_asset_ids: targetAssetIds, finding_ids: findingIds, actions, expected_effects, policy_version, expires_at }),
  );
  return {
    id: crypto.randomUUID(),
    target_asset_ids: targetAssetIds,
    finding_ids: findingIds,
    actions,
    expected_effects,
    policy_version,
    plan_hash,
    status: "awaiting_approval",
    expires_at,
  };
}

function runScript(db: TenantFixtures, run: Pick<MockRun, "objective" | "scopeId" | "targetAssetIds">, plan: Plan): Scripted[] {
  const hosts = hostnames(db, run.targetAssetIds);
  const sessions = db.sessions.filter((s) => s.asset_id && run.targetAssetIds.includes(s.asset_id));
  const findings = db.findings.filter((f) => f.asset_id && run.targetAssetIds.includes(f.asset_id));
  const tool = (agent: string, tool_name: string, args: Record<string, unknown>): Scripted => ({
    ev: { agent_name: agent, event_type: "agent.tool_called", tool_name, status: "started", redacted_details: { arguments: args } },
  });
  const result = (agent: string, tool_name: string, details: Record<string, unknown>, status = "completed"): Scripted => ({
    ev: { agent_name: agent, event_type: "agent.tool_result", tool_name, status, redacted_details: details },
  });
  const stage = (stageName: string, rationale: string): Scripted => ({
    ev: { agent_name: "supervisor", event_type: "agent.stage_changed", tool_name: null, status: "running", redacted_details: { stage: stageName, rationale } },
    stage: stageName,
  });

  return [
    {
      ev: {
        agent_name: "supervisor", event_type: "agent.started", tool_name: null, status: "running",
        redacted_details: {
          objective: run.objective,
          budget: { tool_calls: 20, verification_retries: 2, runtime_seconds: 300 },
          model: "mock: no LLM call (synthetic script)",
          rationale: "Evidence gaps on targets; start with scoped reconnaissance.",
        },
      },
      stage: "Investigating",
    },
    tool("Reconnaissance", "list_sessions", { scope_id: run.scopeId, asset_ids: run.targetAssetIds }),
    result("Reconnaissance", "list_sessions", {
      sessions: sessions.length,
      protocols: [...new Set(sessions.map((s) => s.protocol))],
      assets: hosts,
      evidence_ids: sessions.flatMap((s) => s.evidence_locators ?? []).slice(0, 4),
      gaps: ["certificate chain not observable in TLS 1.3 (OBSERVABILITY_GAP)"],
    }),
    stage("Assessing", "Sessions observed for every target; score posture deterministically."),
    tool("Risk Intelligence", "score_posture", { asset_ids: run.targetAssetIds }),
    result("Risk Intelligence", "score_posture", {
      ranked_findings: findings.slice(0, 4).map((f) => `${f.rule_id} (${f.severity})`),
      hndl_exposure: "exposed",
      lifetime_assumption_years: 10,
      note: "Scores come from the deterministic rules engine, not the model.",
    }),
    tool("Threat Intelligence", "graph_query", { template_id: "affected_assets_by_algorithm", algorithm_id: "X25519" }),
    result("Threat Intelligence", "graph_query", {
      affected_assets: hosts.length,
      validated_advisories: 0,
      note: "No validated advisory; exposure is harvest-now-decrypt-later on classical key exchange.",
    }),
    tool("Compliance", "knowledge_search", { query: "ML-KEM key establishment for confidential email" }),
    result("Compliance", "knowledge_search", {
      citations: ["NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "RFC 8446 §4.2.8 key_share"],
      certification_claim: false,
    }),
    stage("Planning", "Classical key exchange confirmed; propose message-level hybrid PQC for enrolled endpoints."),
    {
      ev: {
        agent_name: "Remediation", event_type: "agent.tool_called", tool_name: "apply_server_config", status: "denied",
        redacted_details: {
          arguments: { target: hosts[0] ?? "target", change: "[REDACTED]" },
          reason_code: "WRITE_TOOL_NOT_ALLOWED",
          message: "Tool gateway: agents cannot change server settings. Propose a typed plan for human approval instead.",
        },
      },
    },
    tool("Remediation", "policy_preview", { profile: "HYBRID_PQC_V1", recipients: "[REDACTED: 2 identities]" }),
    {
      ...result("Remediation", "policy_preview", {
        plan_id: plan.id,
        plan_hash: plan.plan_hash,
        actions: plan.actions?.length ?? 0,
        compatibility: "alice@, bob@ capable; carol@ revoked → would be held",
        residual_risk: "Transport KEX_CLASSICAL stays open (message-level plan only).",
      }),
      revealsPlan: true,
    },
    {
      ev: {
        agent_name: "supervisor", event_type: "approval.requested", tool_name: null, status: "waiting",
        redacted_details: { stage: "AwaitingApproval", plan_id: plan.id, plan_hash: plan.plan_hash, approval_id: plan.id, expires_at: plan.expires_at },
      },
      stage: "AwaitingApproval",
    },
  ];
}

export function createSprint2Mocks(deps: { jobs: () => Map<string, JobRecord>; agentStepMs: number }) {
  let runs = new Map<string, MockRun>();
  let plans = new Map<string, MockPlan>();
  let verifications = new Map<string, { tenant: string; result: Verification | null }>();
  let idempotency = new Map<string, { bodyKey: string; status: number; body: unknown }>();

  const stepMs = deps.agentStepMs;

  const visibleCount = (run: MockRun) => {
    if (run.frozenVisible !== null) return run.frozenVisible;
    if (stepMs <= 0) return run.script.length;
    return Math.min(run.script.length, Math.floor((Date.now() - run.createdAt) / stepMs) + 1);
  };

  const eventsOf = (run: MockRun): AgentEvent[] => {
    const n = visibleCount(run);
    const scripted = run.script.slice(0, n).map((s, i) => ({
      ...s.ev,
      seq: i + 1,
      created_at: new Date(run.createdAt + i * Math.max(stepMs, 1)).toISOString(),
    }));
    return [...scripted, ...run.appended.map((a) => a.ev)];
  };

  const stageOf = (run: MockRun): string => {
    let current = "Queued";
    for (const s of run.script.slice(0, visibleCount(run))) if (s.stage) current = s.stage;
    for (const a of run.appended) if (a.stage) current = a.stage;
    return current;
  };

  const statusOf = (run: MockRun): string => {
    if (run.statusOverride) return run.statusOverride;
    return visibleCount(run) < run.script.length ? "running" : "awaiting_approval";
  };

  /** Append post-script events; freezes the scripted part so seq numbers never collide. */
  const append = (run: MockRun, evs: { ev: Omit<AgentEvent, "seq" | "created_at">; stage?: string }[], freezeAt?: number) => {
    if (run.frozenVisible === null) run.frozenVisible = freezeAt ?? run.script.length;
    for (const { ev, stage } of evs) {
      const seq = run.frozenVisible + run.appended.length + 1;
      run.appended.push({ ev: { ...ev, seq, created_at: new Date().toISOString() }, stage });
    }
  };

  const runDetail = (run: MockRun): Schemas["AgentRunDetailResponse"] => {
    const visible = run.script.slice(0, visibleCount(run));
    const events = eventsOf(run);
    return {
      id: run.id,
      scope_id: run.scopeId,
      objective: run.objective,
      target_asset_ids: run.targetAssetIds,
      stage: stageOf(run),
      status: statusOf(run),
      evidence_ids: events.flatMap((e) => {
        const ids = e.redacted_details?.evidence_ids;
        return Array.isArray(ids) ? ids.map(String) : [];
      }),
      plan_ids: visible.some((s) => s.revealsPlan) ? [run.planId] : [],
      budget: {
        tool_calls_used: events.filter((e) => e.event_type === "agent.tool_called").length,
        tool_calls_max: 20,
        verification_retries_max: 2,
        runtime_seconds_max: 300,
        model: "mock (no LLM call)",
      },
      created_at: new Date(run.createdAt).toISOString(),
    };
  };

  /** Idempotency-Key: same key + same body → same response; same key + different body → 409. */
  const idempotent = async (ctx: Ctx, scope: string, body: unknown, run: () => Promise<Response>): Promise<Response> => {
    const key = ctx.request.headers.get("Idempotency-Key");
    if (!key) return run();
    const mapKey = `${ctx.tenant}:${scope}:${key}`;
    const bodyKey = canonicalJson(body);
    const prior = idempotency.get(mapKey);
    if (prior) {
      if (prior.bodyKey !== bodyKey) return errorResponse(409, "IDEMPOTENCY_KEY_REUSED", "Idempotency-Key was reused with a different request body");
      return json(prior.status, prior.body);
    }
    const res = await run();
    if (res.ok) idempotency.set(mapKey, { bodyKey, status: res.status, body: await res.clone().json() });
    return res;
  };

  const findPlan = (ctx: Ctx, id: string) => {
    const p = plans.get(id);
    return p && p.tenant === ctx.tenant ? p : null;
  };
  const findRun = (ctx: Ctx, id: string) => {
    const r = runs.get(id);
    return r && r.tenant === ctx.tenant ? r : null;
  };
  const expired = (p: MockPlan) => Date.parse(p.plan.expires_at) <= Date.now();

  const routes: Record<string, Route> = {
    // ---- Agents ----
    "POST /api/v1/agents/runs": {
      roles: RUN_ROLES,
      handle: async (ctx) => {
        const body = (await ctx.request.json()) as Partial<Schemas["AgentRunCreateRequest"]>;
        return idempotent(ctx, "agent-run", body, async () => {
          const objective = (body.objective ?? "").trim();
          const targets = body.target_asset_ids ?? [];
          if (objective.length < 3 || objective.length > 500 || targets.length === 0 || !isUuidish(body.scope_id)) {
            return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
          }
          if (targets.some((id) => !ctx.db.assets.some((a) => a.id === id))) {
            return errorResponse(404, "ASSET_NOT_FOUND", "One or more target assets are not visible in this tenant");
          }
          const findingIds = targetFindings(ctx.db, targets);
          const plan = await buildPlan(ctx.tenant, targets, findingIds, ctx.db);
          const id = crypto.randomUUID();
          const run: MockRun = {
            id, tenant: ctx.tenant, objective, scopeId: body.scope_id!, targetAssetIds: targets,
            createdAt: Date.now(), script: [], appended: [], frozenVisible: null, statusOverride: null, planId: plan.id,
          };
          run.script = runScript(ctx.db, run, plan);
          runs.set(id, run);
          plans.set(plan.id, { plan, tenant: ctx.tenant, runId: id, createdBy: actorOf(ctx), approvals: [], actionId: null, executionJobId: null, executed: false });
          return json(202, { run_id: id, status: "queued", status_url: `/api/v1/agents/runs/${id}` } satisfies Schemas["AgentRunAcceptedResponse"]);
        });
      },
    },
    "GET /api/v1/agents/runs": {
      roles: [...RUN_ROLES, "approver", "operator", "auditor", "admin"],
      handle: (ctx) => {
        const items = [...runs.values()].filter((r) => r.tenant === ctx.tenant).reverse().map(runDetail);
        return json(200, { items, next_cursor: null, total: items.length });
      },
    },
    "GET /api/v1/agents/runs/{run_id}": {
      roles: RUN_ROLES,
      handle: (ctx) => {
        const run = findRun(ctx, ctx.path.run_id);
        return run ? json(200, runDetail(run)) : errorResponse(404, "AGENT_RUN_NOT_FOUND", `Agent run ${ctx.path.run_id} not found`);
      },
    },
    "GET /api/v1/agents/runs/{run_id}/events": {
      roles: RUN_ROLES,
      handle: (ctx) => {
        const run = findRun(ctx, ctx.path.run_id);
        if (!run) return errorResponse(404, "AGENT_RUN_NOT_FOUND", `Agent run ${ctx.path.run_id} not found`);
        const since = Number(ctx.query.since_seq ?? 0);
        const items = eventsOf(run).filter((e) => e.seq > since);
        return json(200, { items, next_cursor: null, total: items.length });
      },
    },
    "POST /api/v1/agents/runs/{run_id}/cancel": {
      roles: RUN_ROLES,
      handle: async (ctx) => {
        const run = findRun(ctx, ctx.path.run_id);
        if (!run) return errorResponse(404, "AGENT_RUN_NOT_FOUND", `Agent run ${ctx.path.run_id} not found`);
        const body = (await ctx.request.json()) as Partial<Schemas["AgentRunCancelRequest"]>;
        const reason = (body.reason ?? "").trim();
        if (!reason || reason.length > 300) return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
        if (["cancelled", "completed", "escalated", "failed"].includes(statusOf(run))) {
          return errorResponse(409, "RUN_ALREADY_TERMINAL", `Run is already ${statusOf(run)}`);
        }
        append(
          run,
          [{ ev: { agent_name: "supervisor", event_type: "agent.cancelled", tool_name: null, status: "cancelled", redacted_details: { reason, actor: actorOf(ctx) } }, stage: "Cancelled" }],
          visibleCount(run),
        );
        run.statusOverride = "cancelled";
        const plan = plans.get(run.planId);
        if (plan && plan.plan.status === "awaiting_approval") plan.plan.status = "cancelled";
        return json(200, runDetail(run));
      },
    },

    // ---- Remediation plans ----
    "POST /api/v1/remediation/plans": {
      roles: RUN_ROLES,
      handle: async (ctx) => {
        const body = (await ctx.request.json()) as Partial<Schemas["RemediationPlanCreateRequest"]>;
        return idempotent(ctx, "plan", body, async () => {
          const findingIds = body.finding_ids ?? [];
          const targets = body.target_asset_ids ?? [];
          if (findingIds.length === 0 || targets.length === 0) return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
          if (findingIds.some((id) => !ctx.db.findings.some((f) => f.id === id))) {
            return errorResponse(404, "FINDING_NOT_FOUND", "One or more findings are not visible in this tenant");
          }
          const plan = await buildPlan(ctx.tenant, targets, findingIds, ctx.db);
          plans.set(plan.id, { plan, tenant: ctx.tenant, runId: null, createdBy: actorOf(ctx), approvals: [], actionId: null, executionJobId: null, executed: false });
          const jobId = crypto.randomUUID();
          deps.jobs().set(jobId, { polls: 0, tenant: ctx.tenant, kind: "remediation_plan", resourceId: plan.id });
          return json(202, { job_id: jobId, status: "queued", status_url: `/api/v1/jobs/${jobId}` } satisfies Schemas["JobAcceptedResponse"]);
        });
      },
    },
    "GET /api/v1/remediation/plans": {
      roles: PLAN_VIEWERS,
      handle: (ctx) => {
        const items = [...plans.values()]
          .filter((p) => p.tenant === ctx.tenant)
          .reverse()
          .map((p) => {
            if (p.plan.status === "awaiting_approval" && expired(p)) p.plan.status = "expired";
            return p.plan;
          });
        return json(200, { items, next_cursor: null, total: items.length });
      },
    },
    "GET /api/v1/remediation/plans/{plan_id}": {
      roles: PLAN_VIEWERS,
      handle: (ctx) => {
        const p = findPlan(ctx, ctx.path.plan_id);
        if (!p) return errorResponse(404, "PLAN_NOT_FOUND", `Remediation plan ${ctx.path.plan_id} not found`);
        if (p.plan.status === "awaiting_approval" && expired(p)) p.plan.status = "expired";
        return json(200, p.plan);
      },
    },
    "POST /api/v1/approvals/{approval_id}": {
      roles: ["approver"],
      handle: async (ctx) => {
        const body = (await ctx.request.json()) as Partial<Schemas["ApprovalDecisionRequest"]>;
        return idempotent(ctx, `approval:${ctx.path.approval_id}`, body, async () => {
          // Convention until the contract exposes approval_id on the plan: approval request id == plan id (GAP-015).
          const p = findPlan(ctx, ctx.path.approval_id);
          if (!p) return errorResponse(404, "APPROVAL_NOT_FOUND", `Approval ${ctx.path.approval_id} not found`);
          const reason = (body.reason ?? "").trim();
          if (!["approved", "denied"].includes(body.decision ?? "") || reason.length < 3 || (body.plan_hash ?? "").length !== 64) {
            return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
          }
          if (expired(p)) {
            p.plan.status = "expired";
            return errorResponse(409, "PLAN_EXPIRED", "Plan expired; it must be regenerated and re-approved");
          }
          if (p.plan.status !== "awaiting_approval") return errorResponse(409, "APPROVAL_ALREADY_DECIDED", `Plan is already ${p.plan.status}`);
          if (body.plan_hash !== p.plan.plan_hash) {
            return errorResponse(409, "PLAN_HASH_MISMATCH", "Approval must bind the exact current plan_hash; re-inspect the plan");
          }
          if (actorOf(ctx) === p.createdBy) return errorResponse(403, "SELF_APPROVAL_FORBIDDEN", "The plan author cannot approve their own plan");

          const record: Approval = {
            id: crypto.randomUUID(), plan_id: p.plan.id, plan_hash: p.plan.plan_hash, actor_id: actorOf(ctx),
            decision: body.decision!, reason, expires_at: p.plan.expires_at, created_at: new Date().toISOString(),
          };
          p.approvals.push(record);
          p.plan.status = body.decision === "approved" ? "approved" : "denied";
          const run = p.runId ? runs.get(p.runId) : undefined;
          if (run && !run.statusOverride) {
            const approved = body.decision === "approved";
            append(run, [{
              ev: { agent_name: "supervisor", event_type: "approval.decided", tool_name: null, status: approved ? "completed" : "denied", redacted_details: { decision: record.decision, plan_hash: record.plan_hash, approver: record.actor_id, reason } },
              stage: approved ? "Executing" : "Cancelled",
            }]);
            run.statusOverride = approved ? "executing" : "cancelled";
          }
          return json(200, record);
        });
      },
    },
    "POST /api/v1/remediation/plans/{plan_id}/execute": {
      roles: ["operator", "endpoint"],
      handle: async (ctx) => {
        const body = (await ctx.request.json()) as Partial<Schemas["PlanExecuteRequest"]>;
        return idempotent(ctx, `execute:${ctx.path.plan_id}`, body, async () => {
          const p = findPlan(ctx, ctx.path.plan_id);
          if (!p) return errorResponse(404, "PLAN_NOT_FOUND", `Remediation plan ${ctx.path.plan_id} not found`);
          if ((body.plan_hash ?? "").length !== 64 || !isUuidish(body.approval_id)) return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
          if (body.plan_hash !== p.plan.plan_hash) return errorResponse(409, "PLAN_HASH_MISMATCH", "Execution must reference the exact approved plan_hash");
          const approval = p.approvals.find((a) => a.id === body.approval_id);
          if (!approval) return errorResponse(409, "APPROVAL_INVALID", "No approval with this id exists for this plan");
          if (approval.decision !== "approved") return errorResponse(409, "PLAN_DENIED", "A denied plan never executes");
          if (expired(p)) return errorResponse(409, "PLAN_EXPIRED", "Approval expired before execution; re-plan and re-approve");
          if (p.executionJobId) {
            return json(202, { job_id: p.executionJobId, status: "queued", status_url: `/api/v1/jobs/${p.executionJobId}` });
          }
          const actionId = crypto.randomUUID();
          const jobId = crypto.randomUUID();
          p.actionId = actionId;
          p.executionJobId = jobId;
          p.plan.status = "executing";
          deps.jobs().set(jobId, {
            polls: 0, tenant: ctx.tenant, kind: "remediation_execute", resourceId: actionId,
            onDone: () => {
              p.executed = true;
              p.plan.status = "executed";
              const run = p.runId ? runs.get(p.runId) : undefined;
              if (run) {
                append(run, [
                  { ev: { agent_name: "supervisor", event_type: "action.finished", tool_name: "restricted_executor", status: "completed", redacted_details: { action_id: actionId, receipt: "endpoint policy v4 pushed to 2 enrolled endpoints", idempotency_key: "[REDACTED]" } }, stage: "Verifying" },
                ]);
                run.statusOverride = "verifying";
              }
            },
          });
          return json(202, { job_id: jobId, status: "queued", status_url: `/api/v1/jobs/${jobId}` } satisfies Schemas["JobAcceptedResponse"]);
        });
      },
    },

    // ---- Independent verification ----
    "POST /api/v1/verification": {
      roles: ["operator"],
      handle: async (ctx) => {
        const body = (await ctx.request.json()) as Partial<Schemas["VerificationCreateRequest"]>;
        return idempotent(ctx, "verification", body, async () => {
          const p = [...plans.values()].find((x) => x.tenant === ctx.tenant && x.actionId && x.actionId === body.action_id);
          if (!p) return errorResponse(404, "ACTION_NOT_FOUND", "No executed action with this id in this tenant");
          if (!p.executed) return errorResponse(409, "ACTION_NOT_FINISHED", "Action has not finished executing");
          const verificationId = crypto.randomUUID();
          const jobId = crypto.randomUUID();
          const entry: { tenant: string; result: Verification | null } = { tenant: ctx.tenant, result: null };
          verifications.set(verificationId, entry);
          deps.jobs().set(jobId, {
            polls: 0, tenant: ctx.tenant, kind: "verification", resourceId: verificationId,
            onDone: () => {
              entry.result = {
                id: verificationId,
                action_id: p.actionId!,
                verdict: "partial",
                before_state: {
                  message_quantum_resistance: "failed",
                  required_profile: null,
                  legacy_fallback: "allowed",
                  transport_kex: "X25519 (classical) — KEX_CLASSICAL open",
                },
                after_state: {
                  message_quantum_resistance: "verified",
                  required_profile: "HYBRID_PQC_V1",
                  legacy_fallback: "hold",
                  transport_kex: "X25519 (classical) — KEX_CLASSICAL still open",
                },
                evidence_ids: ["receipt:endpoint-alice:policy-v4", "receipt:endpoint-bob:policy-v4", "probe:mx1:tls13-x25519"],
                verifier_actor: "verifier-service (independent role)",
                created_at: new Date().toISOString(),
              };
              const run = p.runId ? runs.get(p.runId) : undefined;
              if (run) {
                append(run, [
                  { ev: { agent_name: "Verification", event_type: "agent.tool_called", tool_name: "independent_verify", status: "started", redacted_details: { arguments: { action_id: p.actionId } } } },
                  { ev: { agent_name: "Verification", event_type: "agent.tool_result", tool_name: "independent_verify", status: "completed", redacted_details: { verdict: "partial", verified: ["message_quantum_resistance"], still_open: ["KEX_CLASSICAL (transport)"] } } },
                  { ev: { agent_name: "supervisor", event_type: "agent.stage_changed", tool_name: null, status: "escalated", redacted_details: { stage: "Escalated", rationale: "Message layer verified; transport key exchange still classical. Escalated to a human for the hybrid-TLS roadmap." } }, stage: "Escalated" },
                ]);
                run.statusOverride = "escalated";
              }
            },
          });
          return json(202, { job_id: jobId, status: "queued", status_url: `/api/v1/jobs/${jobId}` } satisfies Schemas["JobAcceptedResponse"]);
        });
      },
    },
    "GET /api/v1/verification": {
      roles: VERIFICATION_READERS,
      handle: (ctx) => {
        const items = [...verifications.values()]
          .filter((v) => v.tenant === ctx.tenant && v.result !== null)
          .map((v) => v.result!)
          .reverse();
        return json(200, { items, next_cursor: null, total: items.length });
      },
    },
    "GET /api/v1/verification/{verification_id}": {
      roles: VERIFICATION_READERS,
      handle: (ctx) => {
        const v = verifications.get(ctx.path.verification_id);
        if (!v || v.tenant !== ctx.tenant || !v.result) {
          return errorResponse(404, "VERIFICATION_NOT_FOUND", `Verification ${ctx.path.verification_id} not found`);
        }
        return json(200, v.result);
      },
    },
  };

  return {
    routes,
    reset: () => {
      runs = new Map();
      plans = new Map();
      verifications = new Map();
      idempotency = new Map();
    },
  };
}
