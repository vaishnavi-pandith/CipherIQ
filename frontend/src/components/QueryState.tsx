import type { UseQueryResult } from "@tanstack/react-query";
import { AlertOctagon, Inbox, Lock, RotateCw } from "lucide-react";
import type { ReactNode } from "react";
import { ApiError } from "@/api/errors";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

interface QueryStateProps<T> {
  query: Pick<UseQueryResult<T>, "data" | "error" | "isPending" | "isError" | "refetch" | "isFetching">;
  /** Name used in messages, e.g. "findings". */
  resource: string;
  isEmpty?: (data: T) => boolean;
  emptyMessage?: ReactNode;
  /** Number of skeleton rows while loading. */
  skeletonRows?: number;
  children: (data: T) => ReactNode;
}

/** One place for loading / denied / error / empty / data states, so no page shows a blank or fake-green view. */
export function QueryState<T>({
  query,
  resource,
  isEmpty,
  emptyMessage,
  skeletonRows = 4,
  children,
}: QueryStateProps<T>) {
  if (query.isPending) {
    return (
      <div role="status" aria-live="polite" aria-busy="true" className="space-y-2">
        <span className="sr-only">Loading {resource}…</span>
        {Array.from({ length: skeletonRows }, (_, i) => (
          <Skeleton key={i} className="h-8 w-full" />
        ))}
      </div>
    );
  }

  if (query.isError) {
    const err = query.error instanceof ApiError ? query.error : null;
    if (err?.isForbidden) {
      return (
        <div role="alert" className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-950">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <div>
            <div className="font-semibold">Access denied ({err.code})</div>
            <p className="mt-1 text-amber-900">{err.message}. Server-side RBAC is authoritative; switch role to continue.</p>
            {err.requestId && <p className="mt-1 font-mono text-xs text-amber-800">request_id: {err.requestId}</p>}
          </div>
        </div>
      );
    }
    return (
      <div role="alert" className="flex items-start gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-950">
        <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-700" aria-hidden="true" />
        <div className="flex-1">
          <div className="font-semibold">
            Could not load {resource}
            {err ? ` (${err.code})` : ""}
          </div>
          <p className="mt-1 text-rose-900">{err?.message ?? "Unexpected error."}</p>
          {err?.requestId && <p className="mt-1 font-mono text-xs text-rose-800">request_id: {err.requestId}</p>}
        </div>
        <Button variant="secondary" size="sm" onClick={() => void query.refetch()} disabled={query.isFetching}>
          <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
          Retry
        </Button>
      </div>
    );
  }

  const data = query.data as T;
  if (isEmpty?.(data)) {
    return (
      <div role="status" className="flex flex-col items-center gap-2 rounded-xl border border-dashed border-[#CBD8EC] bg-[#F8FAFF] p-8 text-center text-sm text-[#475569]">
        <Inbox className="h-5 w-5 text-[#0A66FF]" aria-hidden="true" />
        <div>{emptyMessage ?? `No ${resource} yet.`}</div>
      </div>
    );
  }

  return <>{children(data)}</>;
}
