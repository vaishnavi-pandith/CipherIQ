/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Absolute API origin (e.g. http://localhost:8000). Empty = same origin via the Vite dev proxy. */
  readonly VITE_API_BASE_URL?: string;
  /** "false" = live FastAPI; anything else = labelled synthetic mock fixtures. Build-time only. */
  readonly VITE_USE_MOCKS?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
