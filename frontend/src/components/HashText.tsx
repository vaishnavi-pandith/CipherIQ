import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { shortHash } from "@/lib/format";

/** Truncated monospace hash with the full value available to copy and to assistive tech. */
export function HashText({ value, chars = 12, label = "hash" }: { value: string; chars?: number; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable: full value is still in the title */
    }
  };
  return (
    <span className="inline-flex items-center gap-1 font-mono text-xs text-cyan-200">
      <span title={value}>
        {shortHash(value, chars)}
        <span className="sr-only"> (full {label}: {value})</span>
      </span>
      <button
        type="button"
        onClick={() => void copy()}
        aria-label={`Copy ${label}`}
        className="rounded p-0.5 text-slate-400 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
      >
        {copied ? <Check className="h-3 w-3" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
      </button>
    </span>
  );
}
