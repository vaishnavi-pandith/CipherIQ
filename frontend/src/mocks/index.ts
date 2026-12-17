import { api } from "@/api/client";
import { createMockServer } from "./router";

export { MOCK_SCOPE_ID } from "./fixtures";

let installed = false;

/** Attach the synthetic mock API to the shared client. Called once from main.tsx in mock mode only. */
export function installMocks(): void {
  if (installed) return;
  installed = true;
  api.use(createMockServer().middleware);
  console.info("[CipherIQ] MOCK MODE: responses are synthetic fixtures, not live evidence.");
}
