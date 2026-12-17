import createClient, { type Middleware } from "openapi-fetch";
import { API_BASE_URL } from "@/lib/env";
import type { components, paths } from "@/types/api.generated";
import { ApiError, toApiError } from "./errors";

/** Generated OpenAPI component schemas, e.g. `Schemas["FindingResponse"]`. */
export type Schemas = components["schemas"];

export const DEV_TOKEN_PATH = "/api/v1/auth/dev-token";

/**
 * Single typed client for the FastAPI contract. Every path, param and body is checked against
 * `contracts/openapi.json` at compile time. Pages never call `fetch` directly.
 */
export const api = createClient<paths>({ baseUrl: API_BASE_URL });

type TokenProvider = () => Promise<string | null>;
type TokenInvalidator = () => void;

let tokenProvider: TokenProvider = async () => null;
let tokenInvalidator: TokenInvalidator = () => {};

/** The auth store registers itself here; keeps the client free of store imports (no cycles). */
export function registerAuth(provider: TokenProvider, invalidator: TokenInvalidator): void {
  tokenProvider = provider;
  tokenInvalidator = invalidator;
}

const authMiddleware: Middleware = {
  async onRequest({ request, schemaPath }) {
    if (schemaPath === DEV_TOKEN_PATH) return request;
    const token = await tokenProvider();
    if (token) request.headers.set("Authorization", `Bearer ${token}`);
    return request;
  },
  onResponse({ response, schemaPath }) {
    // Expired/invalid token: drop it so the next request re-issues one for the current tenant/role.
    if (response.status === 401 && schemaPath !== DEV_TOKEN_PATH) tokenInvalidator();
    return response;
  },
};

api.use(authMiddleware);

interface FetchResult<T> {
  data?: T;
  error?: unknown;
  response: Response;
}

/**
 * Await an openapi-fetch call and return its data, or throw a typed ApiError.
 * Usage: `const page = await unwrap(api.GET("/api/v1/findings", { params: { query } }));`
 */
export async function unwrap<T>(call: Promise<FetchResult<T>>): Promise<T> {
  let result: FetchResult<T>;
  try {
    result = await call;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    // Keep the original exception as `cause` so real bugs are not hidden behind NETWORK_ERROR.
    throw toApiError(0, null, null, err);
  }
  const { data, error, response } = result;
  if (!response.ok || error !== undefined) {
    // Also handled in middleware, but middleware onResponse is skipped when a request is short-circuited.
    if (response.status === 401) tokenInvalidator();
    throw toApiError(response.status, error, response.headers.get("x-request-id"));
  }
  return data as T;
}
