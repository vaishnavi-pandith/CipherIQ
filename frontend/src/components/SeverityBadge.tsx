import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldQuestion } from "lucide-react";

const STYLES: Record<string, { classes: string; Icon: typeof Info }> = {
  critical: { classes: "border-rose-200 bg-rose-50 text-rose-800", Icon: AlertOctagon },
  high: { classes: "border-orange-200 bg-orange-50 text-orange-800", Icon: ShieldAlert },
  medium: { classes: "border-amber-200 bg-amber-50 text-amber-900", Icon: AlertTriangle },
  low: { classes: "border-blue-200 bg-blue-50 text-blue-800", Icon: Info },
  info: { classes: "border-slate-200 bg-slate-100 text-slate-700", Icon: Info },
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const style = STYLES[key] ?? { classes: STYLES.info.classes, Icon: ShieldQuestion };
  const { Icon } = style;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide ${style.classes}`}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {key}
    </span>
  );
}
