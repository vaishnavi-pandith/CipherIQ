import { describe, expect, it } from "vitest";
import {
  activeRole,
  approvalRequests,
  deriveAgentStates,
  isTerminalRun,
  normalizeAgentName,
  normalizeStage,
  type AgentEvent,
} from "@/lib/agents";

const ev = (seq: number, agent_name: string, status: string, extra: Partial<AgentEvent> = {}): AgentEvent => ({
  seq, agent_name, status, event_type: "agent.tool_result", tool_name: null, redacted_details: {}, created_at: "2026-12-17T15:00:00Z", ...extra,
});

describe("normalizeAgentName", () => {
  it.each([
    ["Risk Intelligence", "risk_intelligence"],
    ["risk-intelligence", "risk_intelligence"],
    ["RiskIntelligenceAgent", "risk_intelligence"],
    ["Reconnaissance", "reconnaissance"],
    ["recon", "reconnaissance"],
    ["ThreatIntel", "threat_intelligence"],
    ["supervisor", "supervisor"],
  ])("%s → %s", (input, expected) => {
    expect(normalizeAgentName(input)).toBe(expected);
  });

  it("returns null for unknown agents instead of guessing", () => {
    expect(normalizeAgentName("Exfiltrator")).toBeNull();
    expect(normalizeAgentName("")).toBeNull();
  });
});

describe("deriveAgentStates", () => {
  it("counts tool calls and keeps the latest state per role", () => {
    const states = deriveAgentStates([
      ev(1, "Reconnaissance", "started", { event_type: "agent.tool_called", tool_name: "list_sessions" }),
      ev(2, "Reconnaissance", "completed", { tool_name: "list_sessions" }),
      ev(3, "Compliance", "started", { event_type: "agent.tool_called", tool_name: "knowledge_search" }),
    ]);
    expect(states.reconnaissance).toMatchObject({ state: "completed", toolCalls: 1, lastTool: "list_sessions", lastSeq: 2 });
    expect(states.compliance.state).toBe("running");
    expect(states.verification.state).toBe("idle");
  });

  it("shows a gateway denial as denied and a failure as failed, never as done", () => {
    const states = deriveAgentStates([
      ev(1, "Remediation", "denied", { event_type: "agent.tool_called", tool_name: "apply_server_config" }),
      ev(2, "Verification", "failed"),
    ]);
    expect(states.remediation.state).toBe("denied");
    expect(states.verification.state).toBe("failed");
  });
});

describe("run helpers", () => {
  it("normalises stage spellings", () => {
    expect(normalizeStage("awaiting_approval")).toBe("AwaitingApproval");
    expect(normalizeStage("VERIFYING")).toBe("Verifying");
    expect(normalizeStage(undefined)).toBe("Queued");
    expect(normalizeStage("SomethingNew")).toBe("SomethingNew");
  });

  it("treats completed/cancelled/escalated as terminal but awaiting approval as live", () => {
    expect(isTerminalRun({ status: "cancelled", stage: "Planning" })).toBe(true);
    expect(isTerminalRun({ status: "running", stage: "Escalated" })).toBe(true);
    expect(isTerminalRun({ status: "awaiting_approval", stage: "AwaitingApproval" })).toBe(false);
    expect(isTerminalRun(undefined)).toBe(false);
  });

  it("finds the active role and approval requests", () => {
    const events = [
      ev(1, "Compliance", "completed"),
      ev(2, "supervisor", "waiting", { event_type: "approval.requested", redacted_details: { plan_id: "p1", plan_hash: "a".repeat(64), approval_id: "ap1" } }),
    ];
    expect(activeRole(events)).toBe("compliance");
    expect(approvalRequests(events)).toEqual([{ planId: "p1", planHash: "a".repeat(64), approvalId: "ap1" }]);
  });
});
