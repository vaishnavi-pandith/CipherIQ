/** Helpers for showing a remediation plan exactly as the approver will bind it (docs/specs/policy.md). */

export interface DiffRow {
  key: string;
  before: string;
  after: string;
  changed: boolean;
}

function display(value: unknown): string {
  if (value === undefined) return "(absent)";
  if (value === null) return "null";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** Field-by-field before/after rows over the union of keys, in stable key order. */
export function diffRows(before: unknown, after: unknown): DiffRow[] {
  const b = before && typeof before === "object" && !Array.isArray(before) ? (before as Record<string, unknown>) : {};
  const a = after && typeof after === "object" && !Array.isArray(after) ? (after as Record<string, unknown>) : {};
  const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].sort();
  return keys.map((key) => {
    const before = display(b[key]);
    const after = display(a[key]);
    return { key, before, after, changed: before !== after };
  });
}

/** Keys shown in dedicated sections; everything else in an action is listed as typed arguments. */
const STRUCTURED_KEYS = new Set(["action", "action_type", "before", "after", "preconditions", "rollback", "reversible", "target_asset_ids", "arguments"]);

export function extraActionFields(action: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(action).filter(([k]) => !STRUCTURED_KEYS.has(k)));
}

/**
 * The approver must type the leading characters of the hash they inspected. This proves a human
 * looked at the exact hash; the server still rejects any mismatch (409 PLAN_HASH_MISMATCH).
 */
export const HASH_CONFIRM_CHARS = 8;

export function hashConfirmed(planHash: string, typed: string): boolean {
  const t = typed.trim().toLowerCase();
  return t.length >= HASH_CONFIRM_CHARS && planHash.toLowerCase().startsWith(t);
}

/** Group a 64-hex hash in blocks of 8 so it can be read aloud and compared by eye. */
export function groupHash(hash: string): string {
  return hash.match(/.{1,8}/g)?.join(" ") ?? hash;
}

/** Remaining whole seconds until expiry; 0 when expired or unparsable. */
export function secondsUntil(iso: string, now: number): number {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return 0;
  return Math.max(0, Math.floor((t - now) / 1000));
}

export function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}
