/**
 * SYNTHETIC MOCK API — installed only in mock mode as an openapi-fetch middleware.
 *
 * Handlers are keyed by the OpenAPI `schemaPath`, so they bind to the same contract the live
 * backend implements. RBAC role sets mirror backend `require_roles(...)` exactly, so 401/403
 * behaviour can be demonstrated offline. Unmocked routes fail loudly with 501, never silently.
 */
import type { Middleware } from "openapi-fetch";
import type { Schemas } from "@/api/client";
import type { DemoRole, DemoTenant } from "@/stores/authStore";
import { createFixtures, type TenantFixtures } from "./fixtures";

type Query = Record<string, unknown>;

interface Ctx {
  request: Request;
  query: Query;
  path: Record<string, string>;
  tenant: DemoTenant;
  role: DemoRole;
  db: TenantFixtures;
}

interface Route {
  /** null = no auth required */
  roles: readonly string[] | null;
  handle: (ctx: Ctx) => Response | Promise<Response>;
}

const READERS = ["viewer", "analyst", "operator", "auditor", "admin"] as const;
const ANALYST = ["analyst"] as const;
const MOCK_TOKEN_PREFIX = "mock.";

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "X-Mock": "synthetic" },
  });

let requestSeq = 0;
const errorResponse = (status: number, code: string, message: string) =>
  json(status, { error: { code, message, request_id: `mock-req-${++requestSeq}`, retryable: false } });

function paginate<T>(items: T[], query: Query): { items: T[]; next_cursor: string | null; total: number } {
  const limit = Math.min(Math.max(Number(query.limit ?? 50), 1), 200);
  const offset = query.cursor ? Number(query.cursor) : 0;
  const page = items.slice(offset, offset + limit);
  const next = offset + limit < items.length ? String(offset + limit) : null;
  return { items: page, next_cursor: next, total: items.length };
}

/** Keep items whose field equals the query value for every provided filter. */
function filterBy<T extends object>(items: T[], query: Query, fields: (keyof T & string)[]): T[] {
  return items.filter((item) =>
    fields.every((f) => query[f] === undefined || query[f] === "" || String(item[f]) === String(query[f])),
  );
}

export const GRAPH_TEMPLATES: Schemas["GraphTemplateDescriptor"][] = [
  { template_id: "asset_exposure_paths", title: "Asset exposure paths", description: "Sessions an asset handled, the algorithms negotiated, and linked vulnerabilities/standards.", required_params: ["asset_id"], path_pattern: "Asset-[:HANDLES]->NetworkSession-[:NEGOTIATES]->CryptoAlgorithm-[:AFFECTED_BY|MIGRATES_TO]->Vulnerability|Standard", default_max_depth: 3 },
  { template_id: "session_crypto_profile", title: "Session crypto profile", description: "Protocol, TLS version, key exchange, cipher and findings observed for one session.", required_params: ["session_id"], path_pattern: "NetworkSession-[:NEGOTIATES]->CryptoAlgorithm; NetworkSession<-[:OBSERVED_IN]-Finding", default_max_depth: 2 },
  { template_id: "algorithm_standards", title: "Algorithm standards & vulnerabilities", description: "Standards (e.g. FIPS 203/204, RFC 8446) and CVEs linked to a canonical algorithm ID.", required_params: ["algorithm_id"], path_pattern: "CryptoAlgorithm-[:DEFINED_BY|MIGRATES_TO|AFFECTED_BY]->Standard|Vulnerability", default_max_depth: 2 },
  { template_id: "affected_assets_by_algorithm", title: "Assets affected by algorithm", description: "Assets whose observed sessions negotiated a given canonical algorithm.", required_params: ["algorithm_id"], path_pattern: "CryptoAlgorithm<-[:NEGOTIATES]-NetworkSession<-[:HANDLES]-Asset", default_max_depth: 2 },
  { template_id: "finding_evidence", title: "Finding evidence subgraph", description: "A finding with its session, asset, algorithm, and cited standards/recommendations.", required_params: ["finding_id"], path_pattern: "Finding-[:OBSERVED_IN]->NetworkSession<-[:HANDLES]-Asset; Finding-[:CITES]->Standard", default_max_depth: 3 },
];

async function sha256Hex(blob: Blob): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface MockServer {
  middleware: Middleware;
  /** Reset fixtures and job state (tests). */
  reset: () => void;
}

export function createMockServer(options: { latencyMs?: number } = {}): MockServer {
  const latencyMs = options.latencyMs ?? 250;
  let db = createFixtures();
  let jobs = new Map<string, { polls: number; captureId: string; tenant: DemoTenant }>();

  const routes: Record<string, Route> = {
    "POST /api/v1/auth/dev-token": {
      roles: null,
      handle: async ({ request }) => {
        const body = (await request.json()) as { tenant_slug?: string; role?: string };
        const tenant = body.tenant_slug ?? "tenant-a";
        const role = body.role ?? "analyst";
        if (!["tenant-a", "tenant-b"].includes(tenant)) return errorResponse(422, "VALIDATION_ERROR", "Unknown tenant");
        const tenantId = tenant === "tenant-a" ? "00000000-0000-4000-8000-00000000000a" : "00000000-0000-4000-8000-00000000000b";
        const res: Schemas["DevTokenResponse"] = {
          access_token: `${MOCK_TOKEN_PREFIX}${tenant}.${role}`,
          token_type: "bearer",
          tenant_id: tenantId,
          tenant_slug: tenant,
          role,
          actor_id: `${role}@${tenant}.local`,
        };
        return json(200, res);
      },
    },

    // ---- Forensics (Dev 1 routes) ----
    "GET /api/v1/assets": {
      roles: READERS,
      handle: ({ db, query }) => json(200, paginate(filterBy(db.assets, query, ["kind", "criticality"]), query)),
    },
    "GET /api/v1/captures": {
      roles: ["analyst", "auditor", "admin"],
      handle: ({ db, query }) => json(200, paginate(filterBy(db.captures, query, ["status", "scope_id"]), query)),
    },
    "GET /api/v1/captures/{capture_id}": {
      roles: ANALYST,
      handle: ({ db, path }) => {
        const c = db.captures.find((x) => x.id === path.capture_id);
        return c ? json(200, c) : errorResponse(404, "CAPTURE_NOT_FOUND", `Capture ${path.capture_id} not found`);
      },
    },
    "POST /api/v1/captures": {
      roles: ANALYST,
      handle: async ({ request, db, tenant }) => {
        const form = await request.formData();
        const file = form.get("file");
        const scopeId = form.get("scope_id");
        if (!(file instanceof Blob) || typeof scopeId !== "string") {
          return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
        }
        const filename = file instanceof File ? file.name : "capture.pcapng";
        const captureId = crypto.randomUUID();
        const jobId = crypto.randomUUID();
        const sha256 = await sha256Hex(file);
        db.captures.unshift({
          id: captureId, scope_id: scopeId, filename, sha256, size_bytes: file.size,
          status: "processing", visibility: "unknown", created_at: new Date().toISOString(),
        });
        jobs.set(jobId, { polls: 0, captureId, tenant });
        const res: Schemas["CaptureAcceptedResponse"] = {
          capture_id: captureId, job_id: jobId, sha256, status: "accepted", status_url: `/api/v1/jobs/${jobId}`,
        };
        return json(202, res);
      },
    },
    "GET /api/v1/jobs/{job_id}": {
      roles: ANALYST,
      handle: ({ path, tenant, db }) => {
        const job = jobs.get(path.job_id);
        if (!job || job.tenant !== tenant) return errorResponse(404, "JOB_NOT_FOUND", `Job ${path.job_id} not found`);
        job.polls += 1;
        const progress = Math.min(job.polls * 34, 100);
        const done = progress >= 100;
        if (done) {
          const cap = db.captures.find((c) => c.id === job.captureId);
          if (cap) cap.status = "completed";
        }
        const res: Schemas["JobStatusResponse"] = {
          id: path.job_id, kind: "capture_ingest", status: done ? "succeeded" : "running", progress,
          error_code: null, resource_id: done ? job.captureId : null, updated_at: new Date().toISOString(),
        };
        return json(200, res);
      },
    },
    "GET /api/v1/sessions": {
      roles: ANALYST,
      handle: ({ db, query }) => {
        const items = filterBy(db.sessions, query, ["capture_id", "asset_id", "protocol", "visibility"])
          .slice()
          .sort((a, b) => a.observed_at.localeCompare(b.observed_at) || a.id.localeCompare(b.id))
          .map(({ tls_fields: _t, evidence_locators: _e, ...summary }) => summary);
        return json(200, paginate(items, query));
      },
    },
    "GET /api/v1/sessions/{session_id}": {
      roles: ANALYST,
      handle: ({ db, path }) => {
        const s = db.sessions.find((x) => x.id === path.session_id);
        return s ? json(200, s) : errorResponse(404, "SESSION_NOT_FOUND", `Session ${path.session_id} not found`);
      },
    },
    "GET /api/v1/findings": {
      roles: READERS,
      handle: ({ db, query }) => {
        let items = filterBy(db.findings, query, ["severity", "status", "category", "rule_id", "asset_id", "session_id"]);
        if (query.capture_id) {
          const sessionIds = new Set(db.sessions.filter((s) => s.capture_id === query.capture_id).map((s) => s.id));
          items = items.filter((f) => f.session_id && sessionIds.has(f.session_id));
        }
        items = items.slice().sort((a, b) => b.observed_at.localeCompare(a.observed_at) || a.id.localeCompare(b.id));
        return json(200, paginate(items, query));
      },
    },
    "GET /api/v1/findings/{finding_id}": {
      roles: READERS,
      handle: ({ db, path }) => {
        const f = db.findings.find((x) => x.id === path.finding_id);
        return f ? json(200, f) : errorResponse(404, "FINDING_NOT_FOUND", `Finding ${path.finding_id} not found`);
      },
    },
    "GET /api/v1/risk/posture": { roles: READERS, handle: ({ db }) => json(200, db.posture) },
    "GET /api/v1/quantum/readiness": { roles: READERS, handle: ({ db }) => json(200, db.readiness) },

    // ---- GraphRAG (Dev 2 routes) ----
    "GET /api/v1/graph/templates": { roles: READERS, handle: () => json(200, GRAPH_TEMPLATES) },
    "POST /api/v1/graph/query": {
      roles: ANALYST,
      handle: async ({ request, db }) => {
        const body = (await request.json()) as Schemas["GraphQueryRequest"];
        const template = GRAPH_TEMPLATES.find((t) => t.template_id === body.template_id);
        if (!template) return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
        const params = body.params ?? {};
        const missing = (template.required_params ?? []).filter((p) => !(p in params));
        if (missing.length) {
          return errorResponse(422, "GRAPH_TEMPLATE_PARAMS_MISSING", `Template '${body.template_id}' requires params: ${missing.join(", ")}`);
        }
        if ("tenant_id" in params) {
          return errorResponse(422, "GRAPH_TEMPLATE_PARAM_FORBIDDEN", "tenant_id is derived from the authenticated token and cannot be supplied");
        }
        return json(200, db.graph[body.template_id] ?? { nodes: [], edges: [], evidence_refs: [] });
      },
    },
    "POST /api/v1/knowledge/search": {
      roles: ANALYST,
      handle: ({ db }) =>
        json(200, { citations: db.citations, subgraph: db.graph.asset_exposure_paths ?? { nodes: [], edges: [], evidence_refs: [] } }),
    },

    // ---- Key directory & policies (Dev 2 routes) ----
    "GET /api/v1/identities": {
      roles: READERS,
      handle: ({ db, query }) => {
        let items = filterBy(db.identities, query, ["status"]);
        if (typeof query.email === "string" && query.email) {
          const prefix = query.email.toLowerCase();
          items = items.filter((i) => i.email.toLowerCase().startsWith(prefix));
        }
        return json(200, paginate(items, query));
      },
    },
    "GET /api/v1/keys/{identity}": {
      roles: ["endpoint", "analyst", "admin"],
      handle: ({ db, path }) => {
        const found = db.identities.find((i) => i.email === path.identity && i.status === "active");
        return found ? json(200, found) : errorResponse(404, "IDENTITY_NOT_FOUND", `Identity '${path.identity}' not found`);
      },
    },
    "GET /api/v1/policies": { roles: READERS, handle: ({ db, query }) => json(200, paginate(db.policies, query)) },

    "GET /health/ready": {
      roles: null,
      handle: () => json(200, { status: "ok", version: "mock", details: { mode: "synthetic-mock" } }),
    },
  };

  const middleware: Middleware = {
    async onRequest({ request, schemaPath, params }) {
      const route = routes[`${request.method} ${schemaPath}`];
      if (latencyMs > 0) await new Promise((r) => setTimeout(r, latencyMs));
      if (!route) {
        return errorResponse(501, "MOCK_NOT_IMPLEMENTED", `No mock for ${request.method} ${schemaPath}; run in live mode`);
      }

      let tenant: DemoTenant = "tenant-a";
      let role: DemoRole = "analyst";
      if (route.roles !== null) {
        const header = request.headers.get("Authorization") ?? "";
        const token = header.startsWith("Bearer ") ? header.slice(7) : "";
        if (!token.startsWith(MOCK_TOKEN_PREFIX)) return errorResponse(401, "UNAUTHENTICATED", "Missing or invalid bearer token");
        const [t, r] = token.slice(MOCK_TOKEN_PREFIX.length).split(".");
        if (t !== "tenant-a" && t !== "tenant-b") return errorResponse(401, "UNAUTHENTICATED", "Token tenant is not recognized");
        tenant = t;
        role = r as DemoRole;
        if (!route.roles.includes(role)) {
          return errorResponse(403, "POLICY_DENIED", `Role '${role}' is not authorized for this action`);
        }
      }

      return route.handle({
        request,
        query: (params.query ?? {}) as Query,
        path: (params.path ?? {}) as Record<string, string>,
        tenant,
        role,
        db: db[tenant],
      });
    },
  };

  return {
    middleware,
    reset: () => {
      db = createFixtures();
      jobs = new Map();
    },
  };
}
