/** Shared helpers for the synthetic mock API (router.ts and sprint2.ts). */
import type { DemoRole, DemoTenant } from "@/stores/authStore";
import type { TenantFixtures } from "./fixtures";

export type Query = Record<string, unknown>;

export interface Ctx {
  request: Request;
  query: Query;
  path: Record<string, string>;
  tenant: DemoTenant;
  role: DemoRole;
  db: TenantFixtures;
}

export interface Route {
  /** null = no auth required */
  roles: readonly string[] | null;
  handle: (ctx: Ctx) => Response | Promise<Response>;
}

export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "X-Mock": "synthetic" },
  });

let requestSeq = 0;
export const errorResponse = (status: number, code: string, message: string) =>
  json(status, { error: { code, message, request_id: `mock-req-${++requestSeq}`, retryable: false } });

export function paginate<T>(items: T[], query: Query): { items: T[]; next_cursor: string | null; total: number } {
  const limit = Math.min(Math.max(Number(query.limit ?? 50), 1), 200);
  const offset = query.cursor ? Number(query.cursor) : 0;
  const page = items.slice(offset, offset + limit);
  const next = offset + limit < items.length ? String(offset + limit) : null;
  return { items: page, next_cursor: next, total: items.length };
}

/** Keep items whose field equals the query value for every provided filter. */
export function filterBy<T extends object>(items: T[], query: Query, fields: (keyof T & string)[]): T[] {
  return items.filter((item) =>
    fields.every((f) => query[f] === undefined || query[f] === "" || String(item[f]) === String(query[f])),
  );
}

/** Lowercase hex SHA-256 of a UTF-8 string (WebCrypto). */
export async function sha256Text(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Canonical JSON: sorted keys, no whitespace. Used to derive the synthetic plan_hash. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** A synthetic background job: completes after a few polls, then exposes its resource. */
export interface JobRecord {
  polls: number;
  tenant: string;
  kind: string;
  resourceId: string;
  /** Runs once when the job completes (e.g. mark a capture completed). */
  onDone?: () => void;
  done?: boolean;
}
