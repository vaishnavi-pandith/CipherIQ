/**
 * Resolves the Alice/Bob bridge clients. Live mode builds loopback-checked HTTP clients from env;
 * mock mode and tests register the synthetic in-browser network instead.
 */
import type { BridgePersona } from "@/types/bridge";
import { BRIDGE_ALICE_URL, BRIDGE_BOB_URL } from "./env";
import { BridgeError, createHttpBridgeClient, type BridgeClient } from "./mailBridge";

export type BridgeResolution = { client: BridgeClient; error: null } | { client: null; error: BridgeError };

let registered: Record<BridgePersona, BridgeClient> | null = null;
const live = new Map<BridgePersona, BridgeResolution>();

export function registerBridgeClients(clients: Record<BridgePersona, BridgeClient> | null): void {
  registered = clients;
  live.clear();
}

export function resolveBridge(persona: BridgePersona): BridgeResolution {
  if (registered) return { client: registered[persona], error: null };
  const cached = live.get(persona);
  if (cached) return cached;
  let res: BridgeResolution;
  try {
    res = { client: createHttpBridgeClient(persona, persona === "alice" ? BRIDGE_ALICE_URL : BRIDGE_BOB_URL), error: null };
  } catch (err) {
    res = { client: null, error: err instanceof BridgeError ? err : new BridgeError(0, "BRIDGE_CONFIG", String(err)) };
  }
  live.set(persona, res);
  return res;
}
