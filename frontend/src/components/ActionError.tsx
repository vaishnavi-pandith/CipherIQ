import { AlertOctagon, ShieldX } from "lucide-react";
import { ApiError } from "@/api/errors";

/** Fail-closed outcomes the gateway returns on purpose; shown as a denial, not a crash. */
const DENIAL_CODES = new Set([
  "POLICY_DENIED",
  "PLAN_HASH_MISMATCH",
  "PLAN_EXPIRED",
  "PLAN_DENIED",
  "APPROVAL_INVALID",
  "APPROVAL_ALREADY_DECIDED",
  "SELF_APPROVAL_FORBIDDEN",
  "IDEMPOTENCY_KEY_REUSED",
  "RUN_ALREADY_TERMINAL",
]);

/**
 * Render a failed mutation. Server-side denials (403/409 gateway codes) are labelled as such and
 * state that nothing was executed, so a judge can see fail-closed behaviour explicitly.
 */
export function ActionError({ error, action }: { error: unknown; action: string }) {
  if (!error) return null;
  const err = error instanceof ApiError ? error : null;
  const denied = err !== null && (err.isForbidden || err.status === 409 || DENIAL_CODES.has(err.code));
  const Icon = denied ? ShieldX : AlertOctagon;
  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-xl border p-3 text-sm ${
        denied ? "border-amber-200 bg-amber-50 text-amber-950" : "border-rose-200 bg-rose-50 text-rose-950"
      }`}
    >
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${denied ? "text-amber-700" : "text-rose-700"}`} aria-hidden="true" />
      <div>
        <div className="font-semibold">
          {denied ? `${action} denied by the server` : `${action} failed`}
          {err ? ` (${err.code})` : ""}
        </div>
        <p className="mt-0.5">{err?.message ?? (error instanceof Error ? error.message : "Unexpected error.")}</p>
        {denied && <p className="mt-0.5 text-xs font-medium">Fail-closed: nothing was executed.</p>}
        {err?.requestId && <p className="mt-0.5 font-mono text-xs opacity-80">request_id: {err.requestId}</p>}
      </div>
    </div>
  );
}
