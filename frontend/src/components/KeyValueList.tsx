import { humanize } from "@/lib/format";
import { UnknownField } from "./UnknownField";

interface KeyValueListProps {
  data: Record<string, unknown>;
  /** Per-field reasons for unknown values. */
  reasons?: Record<string, string>;
  /** Field order; unlisted keys follow alphabetically. */
  order?: string[];
}

function renderValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** Untrusted key/value data rendered as plain text; null/missing values show an explicit Unknown. */
export function KeyValueList({ data, reasons = {}, order = [] }: KeyValueListProps) {
  const keys = [...order.filter((k) => k in data || k in reasons), ...Object.keys(data).filter((k) => !order.includes(k)).sort()];
  if (keys.length === 0) return <p className="text-sm text-[#64748B]">No fields recorded.</p>;
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-sm sm:grid-cols-[minmax(10rem,auto)_1fr]">
      {keys.map((key) => (
        <div key={key} className="contents">
          <dt className="font-medium text-[#64748B]">{humanize(key)}</dt>
          <dd className="break-words text-[#0B1A33]">
            <UnknownField value={data[key]} reason={reasons[key]} render={renderValue} />
          </dd>
        </div>
      ))}
    </dl>
  );
}
