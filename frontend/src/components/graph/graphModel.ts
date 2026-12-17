import type { Schemas } from "@/api/client";

export type GraphNode = Schemas["GraphNode"];
export type GraphEdge = Schemas["GraphEdge"];

export interface GraphState {
  nodes: GraphNode[];
  edges: GraphEdge[];
  evidenceRefs: string[];
}

export const EMPTY_GRAPH: GraphState = { nodes: [], edges: [], evidenceRefs: [] };

/** Visual encoding: colour AND shape per label, so node type is never conveyed by colour alone. */
export const LABEL_STYLES: Record<string, { color: string; shape: string; legend: string }> = {
  Asset: { color: "#0A66FF", shape: "round-rectangle", legend: "Rounded rectangle" },
  NetworkSession: { color: "#6366F1", shape: "ellipse", legend: "Circle" },
  CryptoAlgorithm: { color: "#D97706", shape: "diamond", legend: "Diamond" },
  Standard: { color: "#059669", shape: "rectangle", legend: "Square" },
  Vulnerability: { color: "#E11D48", shape: "triangle", legend: "Triangle" },
  Threat: { color: "#BE123C", shape: "triangle", legend: "Triangle" },
  Remediation: { color: "#0284C7", shape: "rectangle", legend: "Square" },
  Finding: { color: "#EA580C", shape: "hexagon", legend: "Hexagon" },
};

export const DEFAULT_STYLE = { color: "#64748B", shape: "ellipse", legend: "Circle" };

export function primaryLabel(node: GraphNode): string {
  return node.labels?.[0] ?? "Node";
}

export function nodeName(node: GraphNode): string {
  const name = node.properties?.name;
  return typeof name === "string" && name ? name : node.id;
}

export const edgeKey = (e: GraphEdge) => `${e.source}|${e.relationship}|${e.target}`;

/** One-hop expansion per node label (template + param). See docs/gaps/GAP-010. */
export const EXPANSIONS: Record<string, { templateId: Schemas["GraphTemplateDescriptor"]["template_id"]; param: string }> = {
  Asset: { templateId: "asset_exposure_paths", param: "asset_id" },
  NetworkSession: { templateId: "session_crypto_profile", param: "session_id" },
  CryptoAlgorithm: { templateId: "algorithm_standards", param: "algorithm_id" },
  Finding: { templateId: "finding_evidence", param: "finding_id" },
};

/** Template param for a node: explicit property, else the id after its "type:" prefix. */
export function expansionParam(node: GraphNode, param: string): string {
  const prop = node.properties?.[param];
  if (typeof prop === "string" && prop) return prop;
  const idx = node.id.indexOf(":");
  return idx >= 0 ? node.id.slice(idx + 1) : node.id;
}

export interface MergeResult {
  graph: GraphState;
  added: number;
  capped: boolean;
}

/** Merge a query result into the graph, deduplicated, refusing to exceed the node cap. */
export function mergeGraph(current: GraphState, incoming: Schemas["GraphQueryResponse"], cap: number): MergeResult {
  const nodeIds = new Set(current.nodes.map((n) => n.id));
  const newNodes = (incoming.nodes ?? []).filter((n) => !nodeIds.has(n.id));
  if (current.nodes.length + newNodes.length > cap) {
    return { graph: current, added: 0, capped: true };
  }
  const allIds = new Set([...nodeIds, ...newNodes.map((n) => n.id)]);
  const edgeKeys = new Set(current.edges.map(edgeKey));
  const newEdges = (incoming.edges ?? []).filter(
    (e) => !edgeKeys.has(edgeKey(e)) && allIds.has(e.source) && allIds.has(e.target),
  );
  return {
    graph: {
      nodes: [...current.nodes, ...newNodes],
      edges: [...current.edges, ...newEdges],
      evidenceRefs: [...new Set([...current.evidenceRefs, ...(incoming.evidence_refs ?? [])])],
    },
    added: newNodes.length,
    capped: false,
  };
}
