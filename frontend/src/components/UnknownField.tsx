import { HelpCircle } from "lucide-react";
import type { ReactNode } from "react";

export const DEFAULT_UNKNOWN_REASON = "Not observable in the available evidence";

export function isUnknownValue(value: unknown): boolean {
  return value === null || value === undefined || value === "";
}

interface UnknownFieldProps {
  value: unknown;
  /** Why the value is missing (shown visibly and to screen readers). */
  reason?: string | null;
  /** Custom renderer for known values; defaults to String(value). */
  render?: (value: unknown) => ReactNode;
}

/**
 * Render an observed value, or an explicit "Unknown" label with its reason.
 * Missing evidence is never shown as blank, zero, false, or a passing state.
 */
export function UnknownField({ value, reason, render }: UnknownFieldProps) {
  if (!isUnknownValue(value)) {
    return <>{render ? render(value) : typeof value === "boolean" ? (value ? "Yes" : "No") : String(value)}</>;
  }
  const why = reason || DEFAULT_UNKNOWN_REASON;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className="inline-flex items-center gap-1 rounded border border-slate-600/70 bg-slate-800/80 px-1.5 py-0.5 text-xs font-medium text-slate-300">
        <HelpCircle className="h-3 w-3" aria-hidden="true" />
        Unknown
      </span>
      <span className="text-xs text-slate-400">{why}</span>
    </span>
  );
}
