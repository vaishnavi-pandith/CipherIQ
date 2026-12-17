/** Build-time configuration. Mock mode cannot be toggled at runtime, so mock and live data never mix. */
export const API_BASE_URL: string = import.meta.env.VITE_API_BASE_URL ?? "";

export const USE_MOCKS: boolean = (import.meta.env.VITE_USE_MOCKS ?? "true") !== "false";

/** Local endpoint mail bridges (contracts/endpoint-bridge.md). Must be loopback; enforced in lib/mailBridge.ts. */
export const BRIDGE_ALICE_URL: string = import.meta.env.VITE_BRIDGE_ALICE_URL ?? "http://127.0.0.1:8101";
export const BRIDGE_BOB_URL: string = import.meta.env.VITE_BRIDGE_BOB_URL ?? "http://127.0.0.1:8102";
