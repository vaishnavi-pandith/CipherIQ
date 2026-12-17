import { api } from "@/api/client";
import { registerBridgeClients } from "@/lib/bridgeRegistry";
import { createMockBridgeNetwork } from "./mailBridge";
import { createMockServer } from "./router";

export { MOCK_SCOPE_ID } from "./fixtures";

let installed = false;

/** Attach the synthetic mock API to the shared client. Called once from main.tsx in mock mode only. */
export function installMocks(): void {
  if (installed) return;
  installed = true;
  api.use(createMockServer().middleware);
  // Synthetic local mail bridge (no cryptography); /mail labels it on screen.
  registerBridgeClients(createMockBridgeNetwork().clients);
  console.info("[CipherIQ] MOCK MODE: responses are synthetic fixtures, not live evidence.");
}
