import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldQuestion } from "lucide-react";

const STYLES: Record<string, { classes: string; Icon: typeof Info }> = {
  critical: { classes: "border-rose-600/70 bg-rose-950/80 text-rose-200", Icon: AlertOctagon },
  high: { classes: "border-orange-600/70 bg-orange-950/70 text-orange-200", Icon: ShieldAlert },
  medium: { classes: "border-amber-600/70 bg-amber-950/60 text-amber-200", Icon: AlertTriangle },
  low: { classes: "border-sky-700/70 bg-sky-950/60 text-sky-200", Icon: Info },
  info: { classes: "border-slate-600/70 bg-slate-800/80 text-slate-200", Icon: Info },
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const style = STYLES[key] ?? { classes: STYLES.info.classes, Icon: ShieldQuestion };
  const { Icon } = style;
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${style.classes}`}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {key}
    </span>
  );
}
