import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { api, unwrap } from "@/api/client";
import { ApiError } from "@/api/errors";
import { queryClient } from "@/lib/queryClient";
import { createMockServer } from "@/mocks/router";
import { useAuthStore } from "@/stores/authStore";

const server = createMockServer({ latencyMs: 0 });

beforeAll(() => {
  api.use(server.middleware);
});

beforeEach(() => {
  server.reset();
  queryClient.clear();
  useAuthStore.setState({ tenant: "tenant-a", role: "analyst", token: null, tokenStatus: "idle", tokenError: null });
  localStorage.clear();
  sessionStorage.clear();
});

describe("auth store", () => {
  it("issues a token for the active tenant/role and attaches it to API calls", async () => {
    const token = await useAuthStore.getState().ensureToken();
    expect(token).toBe("mock.tenant-a.analyst");
    expect(useAuthStore.getState().tokenStatus).toBe("ready");

    const findings = await unwrap(api.GET("/api/v1/findings"));
    expect(findings.items.length).toBeGreaterThan(0);
  });

  it("deduplicates concurrent token requests", async () => {
    const [a, b] = await Promise.all([useAuthStore.getState().ensureToken(), useAuthStore.getState().ensureToken()]);
    expect(a).toBe(b);
  });

  it("never persists the token to web storage", async () => {
    await useAuthStore.getState().ensureToken();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("switching tenant drops the token and every cached query", async () => {
    await useAuthStore.getState().ensureToken();
    queryClient.setQueryData(["tenant-a", "analyst", "findings"], { items: ["tenant-a secret"] });

    useAuthStore.getState().setTenant("tenant-b");
    expect(queryClient.getQueryCache().getAll()).toHaveLength(0);

    const token = await useAuthStore.getState().ensureToken();
    expect(token).toBe("mock.tenant-b.analyst");
    const findings = await unwrap(api.GET("/api/v1/findings"));
    expect(findings.items).toEqual([]);
  });

  it("switching role re-issues the token so server RBAC applies", async () => {
    await useAuthStore.getState().ensureToken();
    useAuthStore.getState().setRole("viewer");
    const err = await unwrap(api.GET("/api/v1/sessions")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).code).toBe("POLICY_DENIED");
  });

  it("drops an invalid token on 401 so the next call re-issues one", async () => {
    useAuthStore.setState({ token: "forged-token", tokenStatus: "ready" });
    const err = await unwrap(api.GET("/api/v1/findings")).catch((e: unknown) => e);
    expect((err as ApiError).status).toBe(401);
    expect(useAuthStore.getState().token).toBeNull();

    const findings = await unwrap(api.GET("/api/v1/findings"));
    expect(findings.items.length).toBeGreaterThan(0);
  });
});
