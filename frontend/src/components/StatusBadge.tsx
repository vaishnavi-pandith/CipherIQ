import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  XCircle,
} from "lucide-react";

export type VerificationStatus = "verified" | "failed" | "partial" | "unknown";

const STATUS_STYLES: Record<
  VerificationStatus,
  { label: string; classes: string; Icon: typeof CheckCircle2 }
> = {
  verified: {
    label: "Verified",
    classes: "bg-emerald-950/70 text-emerald-300 border-emerald-700/60",
    Icon: CheckCircle2,
  },
  failed: {
    label: "Failed",
    classes: "bg-rose-950/70 text-rose-300 border-rose-700/60",
    Icon: XCircle,
  },
  partial: {
    label: "Partial",
    classes: "bg-amber-950/70 text-amber-300 border-amber-700/60",
    Icon: AlertTriangle,
  },
  unknown: {
    label: "Unknown",
    classes: "bg-slate-800/80 text-slate-300 border-slate-600/70",
    Icon: HelpCircle,
  },
};

export function StatusBadge({ status }: { status: VerificationStatus }) {
  const { label, classes, Icon } = STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${classes}`}
    >
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
