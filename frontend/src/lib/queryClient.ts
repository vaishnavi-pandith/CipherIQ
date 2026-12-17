import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "@/api/errors";

const MAX_RETRIES = 2;

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      // Never retry 4xx (auth, RBAC denial, validation, not found); only server-flagged transient errors.
      retry: (failureCount, error) =>
        failureCount < MAX_RETRIES && (!(error instanceof ApiError) || error.retryable),
    },
    mutations: { retry: false },
  },
});
