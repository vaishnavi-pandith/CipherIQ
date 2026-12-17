/**
 * Agent orchestration domain helpers (docs/specs/agents.md). Pure functions only, so the page,
 * the stream layer and the tests share one interpretation of run/agent/stage state.
 */
import type { Schemas } from "@/api/client";

export type AgentEvent = Schemas["AgentEventResponse"];
export type AgentRun = Schemas["AgentRunDetailResponse"];

/** The six required roles plus the supervisor, in display order. */
export const AGENT_ROLES = [
  { id: "supervisor", label: "Supervisor", purpose: "Selects role and tool from objective, evidence gaps and workflow state." },
  { id: "reconnaissance", label: "Reconnaissance", purpose: "Scoped sessions and inventory queries; observed assets and evidence gaps." },
  { id: "risk_intelligence", label: "Risk Intelligence", purpose: "Deterministic scorer and graph exposure paths; ranked findings." },
  { id: "threat_intelligence", label: "Threat Intelligence", purpose: "Allowlisted advisories matched to affected assets." },
  { id: "compliance", label: "Compliance", purpose: "Curated standards retrieval; sourced mappings, no certification claims." },
  { id: "remediation", label: "Remediation", purpose: "Typed proposed plan via policy preview; never mutates directly." },
  { id: "verification", label: "Verification", purpose: "Independent before/after evidence comparison." },
] as const;

export type AgentRoleId = (typeof AGENT_ROLES)[number]["id"];

const ROLE_IDS = new Set<string>(AGENT_ROLES.map((r) => r.id));

/**
 * Map a backend `agent_name` to a role id. The contract types it as a free string (GAP-016),
 * so accept "Risk Intelligence", "risk-intelligence", "RiskIntelligenceAgent", etc.
 * Unrecognised names return null and are shown in the feed only, never silently merged.
 */
export function normalizeAgentName(name: string | null | undefined): AgentRoleId | null {
  if (!name) return null;
  const snake = name
    .replace(/([a-z])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .replace(/_agent$/, "");
  const aliases: Record<string, AgentRoleId> = { recon: "reconnaissance", risk: "risk_intelligence", threat: "threat_intelligence", threat_intel: "threat_intelligence", verifier: "verification" };
  const id = aliases[snake] ?? snake;
  return ROLE_IDS.has(id) ? (id as AgentRoleId) : null;
}

/** Run stages from the state machine in docs/specs/agents.md, in happy-path order. */
export const RUN_STAGES = ["Investigating", "Assessing", "Planning", "AwaitingApproval", "Executing", "Verifying", "Completed"] as const;
export const TERMINAL_STAGES = ["Completed", "Cancelled", "Escalated"] as const;

const STAGE_LOOKUP = new Map<string, string>(
  [...RUN_STAGES, ...TERMINAL_STAGES, "Queued"].map((s) => [s.toLowerCase().replace(/[^a-z]/g, ""), s]),
);

/** "awaiting_approval" → "AwaitingApproval"; unknown stages pass through unchanged. */
export function normalizeStage(stage: string | null | undefined): string {
  if (!stage) return "Queued";
  return STAGE_LOOKUP.get(stage.toLowerCase().replace(/[^a-z]/g, "")) ?? stage;
}

const TERMINAL_RUN_STATUSES = new Set(["completed", "cancelled", "canceled", "failed", "escalated"]);

export function isTerminalRun(run: Pick<AgentRun, "status" | "stage"> | undefined): boolean {
  if (!run) return false;
  return TERMINAL_RUN_STATUSES.has(run.status.toLowerCase()) || (TERMINAL_STAGES as readonly string[]).includes(normalizeStage(run.stage));
}

export type AgentNodeState = "idle" | "running" | "completed" | "failed" | "denied";

export interface AgentNodeSummary {
  state: AgentNodeState;
  toolCalls: number;
  lastTool: string | null;
  lastSeq: number | null;
}

const FAILED = new Set(["failed", "error", "timeout"]);
const DENIED = new Set(["denied", "blocked", "rejected"]);
const DONE = new Set(["completed", "succeeded", "success", "ok", "finished"]);

/**
 * Fold the ordered event list into a per-role summary for the execution graph.
 * The latest event decides a role's state; a denied tool call stays visible as "denied"
 * until the role completes something else, so a guardrail hit is never painted green.
 */
export function deriveAgentStates(events: readonly AgentEvent[]): Record<AgentRoleId, AgentNodeSummary> {
  const out = Object.fromEntries(
    AGENT_ROLES.map((r) => [r.id, { state: "idle", toolCalls: 0, lastTool: null, lastSeq: null } satisfies AgentNodeSummary]),
  ) as Record<AgentRoleId, AgentNodeSummary>;

  for (const ev of events) {
    const role = normalizeAgentName(ev.agent_name);
    if (!role) continue;
    const node = out[role];
    const status = ev.status.toLowerCase();
    node.lastSeq = ev.seq;
    if (ev.tool_name) node.lastTool = ev.tool_name;
    if (ev.event_type === "agent.tool_called") node.toolCalls += 1;

    if (DENIED.has(status)) node.state = "denied";
    else if (FAILED.has(status)) node.state = "failed";
    else if (DONE.has(status) || ev.event_type === "agent.finished") node.state = "completed";
    else node.state = "running";
  }
  return out;
}

/** The most recent role that emitted an event: highlighted as the active edge in the graph. */
export function activeRole(events: readonly AgentEvent[]): AgentRoleId | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const role = normalizeAgentName(events[i].agent_name);
    if (role && role !== "supervisor") return role;
  }
  return null;
}

/** Plan IDs and approval requests surfaced by the run's events (approval.requested payloads). */
export function approvalRequests(events: readonly AgentEvent[]): { planId: string; planHash: string | null; approvalId: string | null }[] {
  const seen = new Map<string, { planId: string; planHash: string | null; approvalId: string | null }>();
  for (const ev of events) {
    if (ev.event_type !== "approval.requested") continue;
    const d = ev.redacted_details ?? {};
    const planId = typeof d.plan_id === "string" ? d.plan_id : null;
    if (!planId) continue;
    seen.set(planId, {
      planId,
      planHash: typeof d.plan_hash === "string" ? d.plan_hash : null,
      approvalId: typeof d.approval_id === "string" ? d.approval_id : null,
    });
  }
  return [...seen.values()];
}
