import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { api } from "@/api/client";
import { queryClient } from "@/lib/queryClient";
import { registerBridgeClients } from "@/lib/bridgeRegistry";
import { createMockBridgeNetwork } from "@/mocks/mailBridge";
import { createMockServer } from "@/mocks/router";
import { useAuthStore, type DemoRole, type DemoTenant } from "@/stores/authStore";

export const mockServer = createMockServer({ latencyMs: 0, agentStepMs: 0 });
export const mockBridge = createMockBridgeNetwork({ latencyMs: 0 });
let installed = false;

/** Install the synthetic mock API on the shared client once per test file. */
export function installTestMocks(): void {
  if (installed) return;
  installed = true;
  api.use(mockServer.middleware);
  registerBridgeClients(mockBridge.clients);
}

/** Reset fixtures, cache and auth to a given tenant/role (call in beforeEach). */
export function resetApp(tenant: DemoTenant = "tenant-a", role: DemoRole = "analyst"): void {
  mockServer.reset();
  mockBridge.reset();
  queryClient.clear();
  useAuthStore.setState({ tenant, role, token: null, tokenStatus: "idle", tokenError: null });
}

export function renderPage(ui: ReactElement, options: { route?: string; state?: unknown } = {}) {
  const { route = "/", state } = options;
  const [pathname, query] = route.split("?");
  const search = query ? `?${query}` : "";
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[{ pathname, search, state }]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}
