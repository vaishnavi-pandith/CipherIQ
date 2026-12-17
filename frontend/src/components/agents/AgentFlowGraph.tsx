import "@xyflow/react/dist/style.css";
import {
  Background,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { memo, useMemo } from "react";
import { AGENT_ROLES, type AgentNodeSummary, type AgentRoleId } from "@/lib/agents";
import { AGENT_STATE_STYLE, AgentStateBadge } from "./AgentStateBadge";

type AgentNodeData = { label: string; purpose: string; summary: AgentNodeSummary; active: boolean };

const AgentNode = memo(function AgentNode({ data }: NodeProps<Node<AgentNodeData>>) {
  const s = AGENT_STATE_STYLE[data.summary.state];
  return (
    <div className={`w-[190px] rounded-xl border-2 bg-white px-3 py-2 text-left ${s.ring}`} title={data.purpose}>
      <Handle type="target" position={Position.Top} className="!h-1.5 !w-1.5 !border-0 !bg-[#94A3B8]" />
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold text-[#0B1A33]">{data.label}</span>
        {data.active && <span className="rounded-full bg-[#0A66FF] px-1.5 text-[10px] font-bold uppercase text-white">active</span>}
      </div>
      <div className="mt-1">
        <AgentStateBadge state={data.summary.state} />
      </div>
      <div className="mt-1 truncate font-mono text-[11px] text-[#64748B]">
        {data.summary.toolCalls} tool call{data.summary.toolCalls === 1 ? "" : "s"}
        {data.summary.lastTool ? ` · ${data.summary.lastTool}` : ""}
      </div>
      <Handle type="source" position={Position.Bottom} className="!h-1.5 !w-1.5 !border-0 !bg-[#94A3B8]" />
    </div>
  );
});

const nodeTypes = { agent: AgentNode };

/** Supervisor on top; the six roles fan out below in pipeline order. */
const POSITIONS: Record<AgentRoleId, { x: number; y: number }> = {
  supervisor: { x: 515, y: 0 },
  reconnaissance: { x: 0, y: 170 },
  risk_intelligence: { x: 210, y: 170 },
  threat_intelligence: { x: 420, y: 170 },
  compliance: { x: 630, y: 170 },
  remediation: { x: 840, y: 170 },
  verification: { x: 1050, y: 170 },
};

export function AgentFlowGraph({
  states,
  active,
}: {
  states: Record<AgentRoleId, AgentNodeSummary>;
  active: AgentRoleId | null;
}) {
  const nodes = useMemo<Node<AgentNodeData>[]>(
    () =>
      AGENT_ROLES.map((r) => ({
        id: r.id,
        type: "agent",
        position: POSITIONS[r.id],
        draggable: false,
        connectable: false,
        data: { label: r.label, purpose: r.purpose, summary: states[r.id], active: active === r.id },
      })),
    [states, active],
  );

  const edges = useMemo<Edge[]>(
    () =>
      AGENT_ROLES.filter((r) => r.id !== "supervisor").map((r) => {
        const isActive = active === r.id;
        const state = states[r.id].state;
        const color = state === "denied" ? "#D97706" : state === "failed" ? "#E11D48" : isActive ? "#0A66FF" : state === "completed" ? "#10B981" : "#CBD8EC";
        return {
          id: `supervisor-${r.id}`,
          source: "supervisor",
          target: r.id,
          animated: isActive,
          style: { stroke: color, strokeWidth: isActive ? 2.5 : 1.5 },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      }),
    [states, active],
  );

  return (
    <div className="h-[340px] w-full overflow-hidden rounded-xl border border-[#E2EBF8] bg-[#F8FAFF]" aria-hidden="true">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.12 }}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        zoomOnScroll={false}
        panOnScroll={false}
        proOptions={{ hideAttribution: true }}
      >
        <Background gap={20} color="#E2EBF8" />
      </ReactFlow>
    </div>
  );
}

