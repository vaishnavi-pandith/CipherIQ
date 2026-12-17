/** Build-time configuration. Mock mode cannot be toggled at runtime, so mock and live data never mix. */
export const API_BASE_URL: string = import.meta.env.VITE_API_BASE_URL ?? "";

export const USE_MOCKS: boolean = (import.meta.env.VITE_USE_MOCKS ?? "true") !== "false";
