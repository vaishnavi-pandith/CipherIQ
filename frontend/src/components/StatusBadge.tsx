import { AlertTriangle, CheckCircle2, HelpCircle, MinusCircle, XCircle } from "lucide-react";

export type VerificationStatus = "verified" | "failed" | "partial" | "unknown" | "not_applicable";

const STATUS_STYLES: Record<VerificationStatus, { label: string; classes: string; Icon: typeof CheckCircle2 }> = {
  verified: { label: "Verified", classes: "bg-emerald-950/70 text-emerald-300 border-emerald-700/60", Icon: CheckCircle2 },
  failed: { label: "Failed", classes: "bg-rose-950/70 text-rose-300 border-rose-700/60", Icon: XCircle },
  partial: { label: "Partial", classes: "bg-amber-950/70 text-amber-300 border-amber-700/60", Icon: AlertTriangle },
  unknown: { label: "Unknown", classes: "bg-slate-800/80 text-slate-300 border-slate-600/70", Icon: HelpCircle },
  not_applicable: { label: "Not applicable", classes: "bg-slate-900 text-slate-300 border-slate-700", Icon: MinusCircle },
};

const ALIASES: Record<string, VerificationStatus> = {
  verified: "verified", pass: "verified", passed: "verified", ok: "verified",
  failed: "failed", fail: "failed",
  partial: "partial",
  unknown: "unknown",
  not_applicable: "not_applicable", "n/a": "not_applicable",
};

/** Map any backend status string to a display status; unrecognized values are shown as Unknown, never green. */
export function toVerificationStatus(value: string | null | undefined): VerificationStatus {
  return (value && ALIASES[value.toLowerCase()]) || "unknown";
}

export function StatusBadge({ status, label }: { status: VerificationStatus; label?: string }) {
  const { label: defaultLabel, classes, Icon } = STATUS_STYLES[status];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${classes}`}>
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{label ?? defaultLabel}</span>
    </span>
  );
}
