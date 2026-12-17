/** Lab upload limit from docs/specs/forensics.md ("initial lab limit 100 MiB configurable"). Server is authoritative. */
export const MAX_CAPTURE_BYTES = 100 * 1024 * 1024;

export const CAPTURE_EXTENSIONS = [".pcap", ".pcapng", ".cap"] as const;

/** Synthetic scope used only by the mock layer (see docs/gaps/GAP-001-scope-discovery.md). */
export const MOCK_SCOPE_ID = "5c0be000-0000-4000-8000-000000000001";

/** Optional pre-configured lab scope for live mode until GET /scopes exists (GAP-001). */
export const LAB_SCOPE_ID: string = import.meta.env.VITE_LAB_SCOPE_ID ?? "";

/** Hard cap on graph nodes kept on the canvas (bounded expansion, docs/specs/graphrag.md). */
export const GRAPH_NODE_CAP = 150;

/** Cap when walking cursor pages for small lab lists. */
export const LIST_PAGE_SIZE = 200;
export const LIST_MAX_PAGES = 5;

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const DIMENSION_LABELS: Record<string, string> = {
  transport: "Transport",
  message_quantum_resistance: "Message quantum resistance",
  identity_assurance: "Identity assurance",
  message_integrity: "Message integrity",
  key_management: "Key management",
};
