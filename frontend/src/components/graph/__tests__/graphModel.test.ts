import { describe, expect, it } from "vitest";
import { EMPTY_GRAPH, expansionParam, mergeGraph } from "@/components/graph/graphModel";

const node = (id: string, labels = ["Asset"], properties: Record<string, unknown> = {}) => ({ id, labels, properties });
const edge = (source: string, target: string, relationship = "HANDLES") => ({ source, target, relationship, properties: {} });

describe("mergeGraph", () => {
  it("deduplicates nodes, edges and evidence", () => {
    const first = mergeGraph(EMPTY_GRAPH, { nodes: [node("a"), node("b")], edges: [edge("a", "b")], evidence_refs: ["e1"] }, 10);
    const second = mergeGraph(first.graph, { nodes: [node("b"), node("c")], edges: [edge("a", "b"), edge("b", "c")], evidence_refs: ["e1", "e2"] }, 10);
    expect(second.added).toBe(1);
    expect(second.graph.nodes.map((n) => n.id)).toEqual(["a", "b", "c"]);
    expect(second.graph.edges).toHaveLength(2);
    expect(second.graph.evidenceRefs).toEqual(["e1", "e2"]);
  });

  it("drops dangling edges whose endpoints are not in the graph", () => {
    const res = mergeGraph(EMPTY_GRAPH, { nodes: [node("a")], edges: [edge("a", "ghost")], evidence_refs: [] }, 10);
    expect(res.graph.edges).toEqual([]);
  });

  it("refuses an expansion that would exceed the node cap and leaves the graph unchanged", () => {
    const base = mergeGraph(EMPTY_GRAPH, { nodes: [node("a"), node("b")], edges: [], evidence_refs: [] }, 3).graph;
    const res = mergeGraph(base, { nodes: [node("c"), node("d")], edges: [], evidence_refs: [] }, 3);
    expect(res.capped).toBe(true);
    expect(res.graph).toBe(base);
  });
});

describe("expansionParam", () => {
  it("prefers an explicit property and falls back to the id suffix", () => {
    expect(expansionParam(node("alg:X25519", ["CryptoAlgorithm"]), "algorithm_id")).toBe("X25519");
    expect(expansionParam(node("n1", ["Asset"], { asset_id: "uuid-1" }), "asset_id")).toBe("uuid-1");
    expect(expansionParam(node("plain", ["Asset"]), "asset_id")).toBe("plain");
  });
});
