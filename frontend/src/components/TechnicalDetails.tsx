import { ChevronRight } from "lucide-react";
import type { ReactNode } from "react";

/**
 * Progressive disclosure box keeping rule IDs, algorithms, hashes, and endpoint URLs
 * accessible on demand while leading with plain language.
 */
export function TechnicalDetails({
  summary = "Technical details",
  children,
  className = "",
  defaultOpen = false,
}: {
  summary?: string;
  children: ReactNode;
  className?: string;
  defaultOpen?: boolean;
}) {
  return (
    <details
      open={defaultOpen}
      className={`group rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] px-3.5 py-2.5 text-xs text-[#334155] ${className}`}
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-semibold text-[#0B1A33] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]">
        <ChevronRight
          className="h-3.5 w-3.5 text-[#0A66FF] transition-transform group-open:rotate-90"
          aria-hidden="true"
        />
        <span>{summary}</span>
      </summary>
      <div className="mt-2.5 space-y-2 border-t border-[#E2EBF8] pt-2.5">{children}</div>
    </details>
  );
}
