import { create } from "zustand";
import { api, registerAuth, unwrap } from "@/api/client";
import { ApiError } from "@/api/errors";
import { USE_MOCKS } from "@/lib/env";
import { queryClient } from "@/lib/queryClient";

export type DemoRole = "analyst" | "approver" | "operator" | "auditor" | "admin" | "viewer";

export type DemoTenant = "tenant-a" | "tenant-b";

export const DEMO_ROLES: readonly DemoRole[] = [
  "analyst",
  "approver",
  "operator",
  "auditor",
  "admin",
  "viewer",
];

export const DEMO_TENANTS: readonly DemoTenant[] = ["tenant-a", "tenant-b"];

export type TokenStatus = "idle" | "loading" | "ready" | "error";

interface AuthState {
  tenant: DemoTenant;
  role: DemoRole;
  useMocks: boolean;
  /** Signed JWT from /auth/dev-token. Memory only: never persisted to localStorage/sessionStorage. */
  token: string | null;
  tokenStatus: TokenStatus;
  tokenError: ApiError | null;
  actorId: string | null;
  tenantId: string | null;
  setTenant: (tenant: DemoTenant) => void;
  setRole: (role: DemoRole) => void;
  /** Return a token for the current tenant/role, issuing one if needed (deduplicates concurrent calls). */
  ensureToken: () => Promise<string | null>;
  invalidateToken: () => void;
}

let inflight: { key: string; promise: Promise<string | null> } | null = null;

const contextKey = (s: Pick<AuthState, "tenant" | "role">) => `${s.tenant}/${s.role}`;

export const useAuthStore = create<AuthState>((set, get) => {
  const switchContext = (patch: Partial<Pick<AuthState, "tenant" | "role">>) => {
    inflight = null;
    set({ ...patch, token: null, tokenStatus: "idle", tokenError: null, actorId: null, tenantId: null });
    // Tenant isolation: drop every cached response so data from the previous context can never render.
    queryClient.clear();
    void get().ensureToken();
  };

  return {
    tenant: "tenant-a",
    role: "analyst",
    useMocks: USE_MOCKS,
    token: null,
    tokenStatus: "idle",
    tokenError: null,
    actorId: null,
    tenantId: null,

    setTenant: (tenant) => {
      if (tenant !== get().tenant) switchContext({ tenant });
    },
    setRole: (role) => {
      if (role !== get().role) switchContext({ role });
    },

    ensureToken: () => {
      const state = get();
      if (state.token) return Promise.resolve(state.token);
      const key = contextKey(state);
      if (inflight?.key === key) return inflight.promise;

      set({ tokenStatus: "loading", tokenError: null });
      const promise = unwrap(
        api.POST("/api/v1/auth/dev-token", {
          body: { tenant_slug: state.tenant, role: state.role },
        }),
      )
        .then((res) => {
          // Context switched while the request was in flight: discard the stale token.
          if (contextKey(get()) !== key) return null;
          set({
            token: res.access_token,
            tokenStatus: "ready",
            actorId: res.actor_id,
            tenantId: res.tenant_id,
          });
          return res.access_token;
        })
        .catch((err: unknown) => {
          if (contextKey(get()) === key) {
            const apiError = err instanceof ApiError ? err : new ApiError({ status: 0, code: "AUTH_FAILED", message: String(err) });
            set({ tokenStatus: "error", tokenError: apiError });
          }
          return null;
        })
        .finally(() => {
          if (inflight?.key === key) inflight = null;
        });

      inflight = { key, promise };
      return promise;
    },

    invalidateToken: () => {
      inflight = null;
      set({ token: null, tokenStatus: "idle" });
    },
  };
});

registerAuth(
  () => useAuthStore.getState().ensureToken(),
  () => useAuthStore.getState().invalidateToken(),
);
