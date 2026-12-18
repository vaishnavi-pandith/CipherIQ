import { CheckCircle2, Clock, PauseCircle, Search } from "lucide-react";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Schemas } from "@/api/client";
import { deriveAgentStates, normalizeAgentName, normalizeStage, type AgentEvent, type AgentRoleId } from "@/lib/agents";

interface StoryStep {
  id: string;
  lead: string;
  summary: string;
  roles: AgentRoleId[];
  done: boolean;
  waiting?: boolean;
  active: boolean;
}

export function AgentStoryTimeline({
  events,
  detail,
}: {
  events: AgentEvent[];
  detail: Schemas["AgentRunDetailResponse"];
}) {
  const states = deriveAgentStates(events);
  const stage = normalizeStage(detail.stage);

  const rolesDone = (ids: AgentRoleId[]) => ids.every((id) => states[id].state === "completed");
  const rolesActive = (ids: AgentRoleId[]) => ids.some((id) => states[id].state === "running");

  const steps: StoryStep[] = [
    {
      id: "found",
      lead: "Found",
      summary: "Identified classical key exchange or transport weaknesses in captured mail traffic.",
      roles: ["reconnaissance", "risk_intelligence"],
      done: rolesDone(["reconnaissance", "risk_intelligence"]),
      active: rolesActive(["reconnaissance", "risk_intelligence"]),
    },
    {
      id: "connected",
      lead: "Connected",
      summary: "Linked the finding to the affected mail server, threat exposure, and standards guidance.",
      roles: ["threat_intelligence", "compliance"],
      done: rolesDone(["threat_intelligence", "compliance"]),
      active: rolesActive(["threat_intelligence", "compliance"]),
    },
    {
      id: "proposed",
      lead: "Proposed",
      summary:
        (detail.plan_ids ?? []).length > 0
          ? `Prepared scoped protection plan ${(detail.plan_ids ?? [])[0].slice(0, 8)} without making direct changes.`
          : "Preparing a typed protection plan without making direct changes.",
      roles: ["remediation"],
      done: rolesDone(["remediation"]) || (detail.plan_ids ?? []).length > 0,
      active: rolesActive(["remediation"]),
    },
    {
      id: "waiting",
      lead: "Waiting for a person",
      summary:
        stage === "Completed" || stage === "Executing" || stage === "Verifying"
          ? "Human approver reviewed and bound the exact plan before execution."
          : "Human approval is required before any policy or key rule can change.",
      roles: ["remediation"],
      done: stage === "Completed" || stage === "Executing" || stage === "Verifying",
      waiting: stage === "AwaitingApproval",
      active: stage === "AwaitingApproval",
    },
    {
      id: "checked",
      lead: "Checked",
      summary: "Assesses independent verification evidence and reports what still needs transport work.",
      roles: ["verification"],
      done: rolesDone(["verification"]) && stage === "Completed",
      active: rolesActive(["verification"]) || stage === "Verifying",
    },
  ];

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>What the investigation accomplished</CardTitle>
          <CardDescription>
            Plain-language summary of results first. Expand any step for the underlying agent and tools, or inspect the full 6-agent graph below.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <ol className="space-y-2.5">
          {steps.map((step) => {
            const roleEvents = events.filter((e) => {
              const role = normalizeAgentName(e.agent_name);
              return role !== null && step.roles.includes(role);
            });
            const tools = [...new Set(roleEvents.map((e) => e.tool_name).filter((t): t is string => Boolean(t)))];
            const Icon = step.waiting ? PauseCircle : step.done ? CheckCircle2 : step.active ? Search : Clock;
            const badgeTone = step.waiting
              ? "border-amber-200 bg-amber-50 text-amber-900"
              : step.done
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : step.active
                  ? "border-[#BFD6FF] bg-[#EEF4FF] text-[#0047B3]"
                  : "border-slate-200 bg-slate-50 text-slate-600";
            const badgeLabel = step.waiting
              ? "Approval required"
              : step.done
                ? "Completed"
                : step.active
                  ? "Running"
                  : "Pending";

            return (
              <li key={step.id} className="rounded-xl border border-[#E2EBF8] bg-white p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex items-start gap-2.5">
                    <Icon className="mt-0.5 h-4 w-4 shrink-0 text-[#0A66FF]" aria-hidden="true" />
                    <div>
                      <span className="text-sm font-bold text-[#0B1A33]">{step.lead}:</span>{" "}
                      <span className="text-sm text-[#334155]">{step.summary}</span>
                    </div>
                  </div>
                  <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${badgeTone}`}>
                    {badgeLabel}
                  </span>
                </div>

                <TechnicalDetails summary={`Technical details · ${step.roles.join(", ")}`} className="mt-2.5">
                  <div className="flex flex-wrap gap-x-4 gap-y-1">
                    <span>
                      <strong className="text-[#0B1A33]">Roles:</strong> {step.roles.join(", ")}
                    </span>
                    <span>
                      <strong className="text-[#0B1A33]">Events recorded:</strong> {roleEvents.length}
                    </span>
                    <span>
                      <strong className="text-[#0B1A33]">Tools called:</strong>{" "}
                      <span className="font-mono">{tools.length > 0 ? tools.join(", ") : "awaiting step"}</span>
                    </span>
                  </div>
                </TechnicalDetails>
              </li>
            );
          })}
        </ol>
      </CardContent>
    </Card>
  );
}
