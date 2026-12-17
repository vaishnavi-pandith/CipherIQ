import { Ban, CheckCircle2, Circle, Loader2, XCircle } from "lucide-react";
import type { AgentNodeState } from "@/lib/agents";

export const AGENT_STATE_STYLE: Record<AgentNodeState, { label: string; ring: string; chip: string; Icon: typeof Circle }> = {
  idle: { label: "Idle", ring: "border-[#CBD8EC]", chip: "bg-slate-100 text-slate-700", Icon: Circle },
  running: { label: "Running", ring: "border-[#0A66FF] shadow-[0_0_0_4px_rgba(10,102,255,0.15)]", chip: "bg-[#EEF4FF] text-[#0047B3]", Icon: Loader2 },
  completed: { label: "Done", ring: "border-emerald-300", chip: "bg-emerald-50 text-emerald-800", Icon: CheckCircle2 },
  failed: { label: "Failed", ring: "border-rose-300", chip: "bg-rose-50 text-rose-800", Icon: XCircle },
  denied: { label: "Denied by gateway", ring: "border-amber-300", chip: "bg-amber-50 text-amber-900", Icon: Ban },
};

/** Icon + text label (never colour alone) for an agent's derived state. */
export function AgentStateBadge({ state }: { state: AgentNodeState }) {
  const s = AGENT_STATE_STYLE[state];
  const Icon = s.Icon;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ${s.chip}`}>
      <Icon className={`h-3 w-3 ${state === "running" ? "animate-spin" : ""}`} aria-hidden="true" />
      {s.label}
    </span>
  );
}
