import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import { useEffect, useRef } from "react";
import { DEFAULT_STYLE, LABEL_STYLES, nodeName, primaryLabel, type GraphState } from "./graphModel";

interface CytoscapeGraphProps {
  graph: GraphState;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}

function toElements(graph: GraphState): ElementDefinition[] {
  return [
    ...graph.nodes.map((n) => {
      const style = LABEL_STYLES[primaryLabel(n)] ?? DEFAULT_STYLE;
      return { group: "nodes" as const, data: { id: n.id, label: nodeName(n), color: style.color, shape: style.shape } };
    }),
    ...graph.edges.map((e) => ({
      group: "edges" as const,
      data: { id: `${e.source}|${e.relationship}|${e.target}`, source: e.source, target: e.target, label: e.relationship },
    })),
  ];
}

/**
 * Canvas graph view. The canvas is not keyboard accessible, so pages must pair it with the
 * node/edge tables (frontend spec: tables as alternative to graphs).
 */
export function CytoscapeGraph({ graph, selectedId, onSelect }: CytoscapeGraphProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;

  useEffect(() => {
    if (!containerRef.current) return;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [],
      wheelSensitivity: 0.2,
      minZoom: 0.2,
      maxZoom: 3,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            shape: "data(shape)" as never,
            label: "data(label)",
            color: "#0B1A33",
            "font-size": 10,
            "font-weight": 600,
            "text-valign": "bottom",
            "text-margin-y": 6,
            "text-wrap": "wrap",
            "text-max-width": "140px",
            width: 30,
            height: 30,
            "border-width": 2.5,
            "border-color": "#FFFFFF",
          },
        },
        { selector: "node:selected", style: { "border-color": "#0A66FF", "border-width": 4 } },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#94A3B8",
            "target-arrow-color": "#94A3B8",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 8,
            color: "#475569",
            "text-rotation": "autorotate",
            "text-background-color": "#FFFFFF",
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
          },
        },
      ],
    });
    cy.on("tap", "node", (evt) => onSelectRef.current(evt.target.id()));
    cy.on("tap", (evt) => {
      if (evt.target === cy) onSelectRef.current(null);
    });
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().remove();
      cy.add(toElements(graph));
    });
    if (graph.nodes.length > 0) {
      cy.layout({ name: "breadthfirst", directed: true, spacingFactor: 1.15, padding: 24, animate: false }).run();
    }
  }, [graph]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.nodes().unselect();
    if (selectedId) cy.getElementById(selectedId).select();
  }, [selectedId, graph]);

  return <div ref={containerRef} className="bg-graph-grid h-[28rem] w-full rounded-xl border border-[#E2EBF8]" />;
}
