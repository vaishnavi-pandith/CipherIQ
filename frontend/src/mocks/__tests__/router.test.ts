// @vitest-environment node
// Node env: jsdom's FormData/File do not interoperate with Node's Request (browsers are fine).
import createClient from "openapi-fetch";
import { beforeEach, describe, expect, it } from "vitest";
import { unwrap } from "@/api/client";
import { ApiError } from "@/api/errors";
import { MOCK_SCOPE_ID } from "@/mocks/fixtures";
import { createMockServer, GRAPH_TEMPLATES } from "@/mocks/router";
import type { paths } from "@/types/api.generated";

const server = createMockServer({ latencyMs: 0 });
const client = createClient<paths>({ baseUrl: "http://cipheriq.test" });
let token = "";
client.use({
  onRequest({ request }) {
    if (token) request.headers.set("Authorization", `Bearer ${token}`);
    return request;
  },
});
client.use(server.middleware);

async function login(tenant: "tenant-a" | "tenant-b", role: string) {
  const res = await unwrap(client.POST("/api/v1/auth/dev-token", { body: { tenant_slug: tenant, role } }));
  token = res.access_token;
  return res;
}

async function expectApiError(call: Promise<unknown>, status: number, code: string) {
  const err = await call.then(() => null, (e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(status);
  expect((err as ApiError).code).toBe(code);
}

beforeEach(() => {
  server.reset();
  token = "";
});

describe("mock API router", () => {
  it("issues a dev token for the requested tenant and role", async () => {
    const res = await login("tenant-a", "analyst");
    expect(res.actor_id).toBe("analyst@tenant-a.local");
    expect(res.access_token).toMatch(/^mock\./);
  });

  it("rejects unauthenticated requests with 401", async () => {
    await expectApiError(unwrap(client.GET("/api/v1/findings")), 401, "UNAUTHENTICATED");
  });

  it("mirrors backend RBAC: viewer may list findings but not sessions", async () => {
    await login("tenant-a", "viewer");
    const findings = await unwrap(client.GET("/api/v1/findings"));
    expect(findings.items.length).toBeGreaterThan(0);
    await expectApiError(unwrap(client.GET("/api/v1/sessions")), 403, "POLICY_DENIED");
  });

  it("isolates tenants: tenant-b sees none of tenant-a's findings", async () => {
    await login("tenant-b", "analyst");
    const findings = await unwrap(client.GET("/api/v1/findings"));
    expect(findings.items).toEqual([]);
  });

  it("applies contract filters and cursor pagination", async () => {
    await login("tenant-a", "analyst");
    const critical = await unwrap(client.GET("/api/v1/findings", { params: { query: { severity: "critical" } } }));
    expect(critical.items.map((f) => f.rule_id)).toEqual(["MAIL_PLAINTEXT"]);

    const page1 = await unwrap(client.GET("/api/v1/findings", { params: { query: { limit: 3 } } }));
    expect(page1.items).toHaveLength(3);
    expect(page1.next_cursor).toBe("3");
    const page2 = await unwrap(client.GET("/api/v1/findings", { params: { query: { limit: 3, cursor: page1.next_cursor } } }));
    expect(page2.items[0].id).not.toBe(page1.items[0].id);
  });

  it("keeps unknown TLS fields as null for the UI to label", async () => {
    await login("tenant-a", "analyst");
    const sessions = await unwrap(client.GET("/api/v1/sessions"));
    const s01 = await unwrap(client.GET("/api/v1/sessions/{session_id}", { params: { path: { session_id: sessions.items[0].id } } }));
    expect(s01.tls_fields?.tls_version).toBe("TLS 1.3");
    expect(s01.tls_fields?.certificate_chain_valid).toBeNull();
  });

  it("never reports a score for dimensions without observations", async () => {
    await login("tenant-a", "viewer");
    const posture = await unwrap(client.GET("/api/v1/risk/posture"));
    for (const d of posture.dimensions ?? []) {
      if (d.status === "unknown") {
        expect(d.score).toBeNull();
        expect(d.coverage_ratio).toBe(0);
      }
    }
  });

  it("uploads a capture with a real SHA-256 and advances the job to completion", async () => {
    await login("tenant-a", "analyst");
    const file = new File([new Uint8Array([1, 2, 3])], "lab.pcapng");
    const accepted = await unwrap(
      client.POST("/api/v1/captures", {
        body: { scope_id: MOCK_SCOPE_ID, file: file as unknown as string },
        bodySerializer: (b) => {
          const fd = new FormData();
          fd.append("scope_id", b.scope_id);
          fd.append("file", b.file as unknown as Blob);
          return fd;
        },
      }),
    );
    // sha256 of bytes 01 02 03
    expect(accepted.sha256).toBe("039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81");

    let status = "";
    for (let i = 0; i < 5 && status !== "succeeded"; i++) {
      const job = await unwrap(client.GET("/api/v1/jobs/{job_id}", { params: { path: { job_id: accepted.job_id } } }));
      status = job.status;
      if (status === "succeeded") expect(job.resource_id).toBe(accepted.capture_id);
    }
    expect(status).toBe("succeeded");

    // Another tenant cannot poll this job.
    await login("tenant-b", "analyst");
    await expectApiError(
      unwrap(client.GET("/api/v1/jobs/{job_id}", { params: { path: { job_id: accepted.job_id } } })),
      404,
      "JOB_NOT_FOUND",
    );
  });

  it("validates graph templates like the backend", async () => {
    await login("tenant-a", "analyst");
    const templates = await unwrap(client.GET("/api/v1/graph/templates"));
    expect(templates.map((t) => t.template_id)).toEqual(GRAPH_TEMPLATES.map((t) => t.template_id));

    await expectApiError(
      unwrap(client.POST("/api/v1/graph/query", { body: { template_id: "asset_exposure_paths", params: {} } })),
      422,
      "GRAPH_TEMPLATE_PARAMS_MISSING",
    );
    await expectApiError(
      unwrap(client.POST("/api/v1/graph/query", { body: { template_id: "asset_exposure_paths", params: { asset_id: "x", tenant_id: "evil" } } })),
      422,
      "GRAPH_TEMPLATE_PARAM_FORBIDDEN",
    );
    const graph = await unwrap(client.POST("/api/v1/graph/query", { body: { template_id: "asset_exposure_paths", params: { asset_id: "x" } } }));
    expect(graph.nodes?.some((n) => n.labels?.includes("Standard"))).toBe(true);
  });

  it("supports auditor-scoped reporting & audit endpoints in Sprint 3", async () => {
    await login("tenant-a", "analyst");
    await expectApiError(unwrap(client.GET("/api/v1/reports")), 403, "POLICY_DENIED");
    await expectApiError(unwrap(client.GET("/api/v1/audit")), 403, "POLICY_DENIED");

    await login("tenant-a", "auditor");
    const created = await unwrap(
      client.POST("/api/v1/reports", { body: { scope_id: MOCK_SCOPE_ID, format: "json", snapshot_label: "Test" } }),
    );
    expect(created.report_id).toMatch(/^[0-9a-f-]{36}$/);
    const reports = await unwrap(client.GET("/api/v1/reports"));
    expect(reports.items.some((r) => r.id === created.report_id)).toBe(true);
    const audit = await unwrap(client.GET("/api/v1/audit"));
    expect(audit.items.some((e) => e.action === "report.generated")).toBe(true);
  });

  it("fails loudly for unmocked routes", async () => {
    await login("tenant-a", "analyst");
    await expectApiError(
      unwrap(client.POST("/api/v1/scans", { body: { scope_id: MOCK_SCOPE_ID, asset_ids: [], profile: "smtp" } })),
      501,
      "MOCK_NOT_IMPLEMENTED",
    );
  });
});
