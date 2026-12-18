import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LIST_MAX_PAGES, LIST_PAGE_SIZE } from "@/lib/constants";
import type { paths } from "@/types/api.generated";
import { api, unwrap, type Schemas } from "./client";
import { useScopedKey } from "./queryKeys";

type QueryOf<P extends keyof paths> = paths[P] extends { get: { parameters: { query?: infer Q } } }
  ? NonNullable<Q>
  : never;

export type FindingFilters = Omit<QueryOf<"/api/v1/findings">, "limit" | "cursor">;
export type SessionFilters = Omit<QueryOf<"/api/v1/sessions">, "limit" | "cursor">;
export type IdentityFilters = Omit<QueryOf<"/api/v1/identities">, "limit" | "cursor">;
export type ReportFilters = Omit<QueryOf<"/api/v1/reports">, "limit" | "cursor">;
export type AuditFilters = Omit<QueryOf<"/api/v1/audit">, "limit" | "cursor">;

export interface ListResult<T> {
  items: T[];
  total: number | null;
  /** More rows exist beyond the page cap; the UI must say so instead of implying completeness. */
  truncated: boolean;
}

interface Page<T> {
  items: T[];
  next_cursor?: string | null;
  total?: number | null;
}

/** Walk cursor pages up to a cap (lab-sized lists). */
async function listAll<T>(fetchPage: (cursor: string | undefined) => Promise<Page<T>>): Promise<ListResult<T>> {
  const items: T[] = [];
  let cursor: string | undefined;
  let total: number | null = null;
  for (let page = 0; page < LIST_MAX_PAGES; page++) {
    const res = await fetchPage(cursor);
    items.push(...res.items);
    total = res.total ?? null;
    if (!res.next_cursor) return { items, total, truncated: false };
    cursor = res.next_cursor;
  }
  return { items, total, truncated: true };
}

/** Drop empty filter values so they are not sent as `?severity=`. */
function clean<T extends object>(filters: T): T {
  return Object.fromEntries(
    Object.entries(filters).filter(([, v]) => v !== undefined && v !== null && v !== ""),
  ) as T;
}

// ---- Forensics ----------------------------------------------------------------------------

export function useAssets() {
  const key = useScopedKey("assets");
  return useQuery({
    queryKey: key,
    queryFn: () =>
      listAll<Schemas["AssetSummary"]>((cursor) =>
        unwrap(api.GET("/api/v1/assets", { params: { query: { limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useCaptures() {
  const key = useScopedKey("captures");
  return useQuery({
    queryKey: key,
    queryFn: () =>
      listAll<Schemas["CaptureResponse"]>((cursor) =>
        unwrap(api.GET("/api/v1/captures", { params: { query: { limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useSessions(filters: SessionFilters, options: { enabled?: boolean } = {}) {
  const f = clean(filters);
  const key = useScopedKey("sessions", f);
  return useQuery({
    queryKey: key,
    enabled: options.enabled ?? true,
    queryFn: () =>
      listAll<Schemas["SessionSummary"]>((cursor) =>
        unwrap(api.GET("/api/v1/sessions", { params: { query: { ...f, limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useSession(sessionId: string | null) {
  const key = useScopedKey("session", sessionId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(sessionId),
    queryFn: () =>
      unwrap(api.GET("/api/v1/sessions/{session_id}", { params: { path: { session_id: sessionId! } } })),
  });
}

export function useFindings(filters: FindingFilters, options: { enabled?: boolean } = {}) {
  const f = clean(filters);
  const key = useScopedKey("findings", f);
  return useQuery({
    queryKey: key,
    enabled: options.enabled ?? true,
    queryFn: () =>
      listAll<Schemas["FindingResponse"]>((cursor) =>
        unwrap(api.GET("/api/v1/findings", { params: { query: { ...f, limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useRiskPosture() {
  const key = useScopedKey("risk-posture");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/risk/posture")) });
}

export function useQuantumReadiness() {
  const key = useScopedKey("quantum-readiness");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/quantum/readiness")) });
}

/** Multipart capture upload with an Idempotency-Key, so a retried click never double-ingests. */
export function useUploadCapture() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ file, scopeId, idempotencyKey }: { file: File; scopeId: string; idempotencyKey: string }) =>
      unwrap(
        api.POST("/api/v1/captures", {
          params: { header: { "Idempotency-Key": idempotencyKey } },
          body: { scope_id: scopeId, file: file as unknown as string },
          bodySerializer: (body) => {
            const form = new FormData();
            form.append("scope_id", body.scope_id);
            form.append("file", body.file as unknown as Blob, file.name);
            return form;
          },
        }),
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("captures") });
    },
  });
}

const TERMINAL_JOB_STATES = new Set(["succeeded", "completed", "failed", "cancelled"]);

export function isTerminalJob(status: string | undefined): boolean {
  return status !== undefined && TERMINAL_JOB_STATES.has(status);
}

/** Poll a job every 1.5 s until it reaches a terminal state. */
export function useJob(jobId: string | null) {
  const key = useScopedKey("job", jobId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(jobId),
    queryFn: () => unwrap(api.GET("/api/v1/jobs/{job_id}", { params: { path: { job_id: jobId! } } })),
    refetchInterval: (query) => (isTerminalJob(query.state.data?.status) ? false : 1500),
    staleTime: 0,
  });
}

// ---- GraphRAG -----------------------------------------------------------------------------

export function useGraphTemplates() {
  const key = useScopedKey("graph-templates");
  return useQuery({
    queryKey: key,
    queryFn: () => unwrap(api.GET("/api/v1/graph/templates")),
    staleTime: 5 * 60_000,
  });
}

export function useGraphQuery() {
  return useMutation({
    mutationFn: (body: Schemas["GraphQueryRequest"]) => unwrap(api.POST("/api/v1/graph/query", { body })),
  });
}

export function useKnowledgeSearch(query: string) {
  const q = query.trim();
  const key = useScopedKey("knowledge", q);
  return useQuery({
    queryKey: key,
    enabled: q.length >= 2,
    queryFn: () => unwrap(api.POST("/api/v1/knowledge/search", { body: { query: q, top_k: 5 } })),
  });
}

// ---- Key directory & policies ---------------------------------------------------------------

export function useIdentities(filters: IdentityFilters) {
  const f = clean(filters);
  const key = useScopedKey("identities", f);
  return useQuery({
    queryKey: key,
    queryFn: () =>
      listAll<Schemas["IdentityPublicBundleResponse"]>((cursor) =>
        unwrap(api.GET("/api/v1/identities", { params: { query: { ...f, limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useKeyLookup(identity: string | null) {
  const key = useScopedKey("key-lookup", identity);
  return useQuery({
    queryKey: key,
    enabled: Boolean(identity),
    retry: false,
    queryFn: () => unwrap(api.GET("/api/v1/keys/{identity}", { params: { path: { identity: identity! } } })),
  });
}

export function usePolicies() {
  const key = useScopedKey("policies");
  return useQuery({
    queryKey: key,
    // GET /policies has no paging params in the contract yet; one page, flagged if the server has more.
    queryFn: async (): Promise<ListResult<Schemas["PolicyResponse"]>> => {
      const res = await unwrap(api.GET("/api/v1/policies"));
      return { items: res.items, total: res.total ?? null, truncated: Boolean(res.next_cursor) };
    },
  });
}

// ---- Agents (Sprint 2, Dev 2 routes) --------------------------------------------------------

/** Persisted tenant-scoped agent runs, newest first. */
export function useAgentRuns() {
  const key = useScopedKey("agent-runs");
  return useQuery({
    queryKey: key,
    retry: false,
    queryFn: () => unwrap(api.GET("/api/v1/agents/runs", { params: { query: { limit: 20 } } })),
  });
}

/** Start a LangGraph run. The Idempotency-Key makes a double click return the same run. */
export function useStartAgentRun() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ body, idempotencyKey }: { body: Schemas["AgentRunCreateRequest"]; idempotencyKey: string }) =>
      unwrap(api.POST("/api/v1/agents/runs", { params: { header: { "Idempotency-Key": idempotencyKey } }, body })),
    onSuccess: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("agent-runs") });
    },
  });
}

/** Run detail, polled every 2 s until the run is terminal (stage, budget, plan IDs). */
export function useAgentRun(runId: string | null, isTerminal: (run: Schemas["AgentRunDetailResponse"] | undefined) => boolean) {
  const key = useScopedKey("agent-run", runId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(runId),
    queryFn: () => unwrap(api.GET("/api/v1/agents/runs/{run_id}", { params: { path: { run_id: runId! } } })),
    refetchInterval: (query) => (isTerminal(query.state.data) ? false : 2000),
    staleTime: 0,
  });
}

export function useCancelAgentRun(runId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (reason: string) =>
      unwrap(api.POST("/api/v1/agents/runs/{run_id}/cancel", { params: { path: { run_id: runId! } }, body: { reason } })),
    onSuccess: (run) => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("agent-run") && q.queryKey.includes(run.id) });
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("agent-runs") });
    },
  });
}

// ---- Remediation, approval & execution gateway (Sprint 2, Dev 2 routes) ---------------------

/** Persisted tenant-scoped remediation plans, newest first. */
export function useRemediationPlans() {
  const key = useScopedKey("remediation-plans");
  return useQuery({
    queryKey: key,
    retry: false,
    queryFn: () => unwrap(api.GET("/api/v1/remediation/plans", { params: { query: { limit: 20 } } })),
  });
}

export function useRemediationPlan(planId: string | null) {
  const key = useScopedKey("remediation-plan", planId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(planId),
    retry: false,
    queryFn: () => unwrap(api.GET("/api/v1/remediation/plans/{plan_id}", { params: { path: { plan_id: planId! } } })),
  });
}

export function useCreateRemediationPlan() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ body, idempotencyKey }: { body: Schemas["RemediationPlanCreateRequest"]; idempotencyKey: string }) =>
      unwrap(api.POST("/api/v1/remediation/plans", { params: { header: { "Idempotency-Key": idempotencyKey } }, body })),
    onSettled: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("remediation-plans") });
    },
  });
}

/** Approve or deny the exact plan_hash the approver inspected. The server rejects stale hashes (409). */
export function useDecideApproval() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ approvalId, body, idempotencyKey }: { approvalId: string; body: Schemas["ApprovalDecisionRequest"]; idempotencyKey: string }) =>
      unwrap(
        api.POST("/api/v1/approvals/{approval_id}", {
          params: { path: { approval_id: approvalId }, header: { "Idempotency-Key": idempotencyKey } },
          body,
        }),
      ),
    onSettled: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("remediation-plan") || q.queryKey.includes("remediation-plans") });
    },
  });
}

export function useExecutePlan() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ planId, body, idempotencyKey }: { planId: string; body: Schemas["PlanExecuteRequest"]; idempotencyKey: string }) =>
      unwrap(
        api.POST("/api/v1/remediation/plans/{plan_id}/execute", {
          params: { path: { plan_id: planId }, header: { "Idempotency-Key": idempotencyKey } },
          body,
        }),
      ),
    onSettled: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("remediation-plan") || q.queryKey.includes("remediation-plans") });
    },
  });
}

export function useTriggerVerification() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ body, idempotencyKey }: { body: Schemas["VerificationCreateRequest"]; idempotencyKey: string }) =>
      unwrap(api.POST("/api/v1/verification", { params: { header: { "Idempotency-Key": idempotencyKey } }, body })),
    onSettled: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("verifications") || q.queryKey.includes("remediation-plan") || q.queryKey.includes("remediation-plans") });
    },
  });
}

export function useVerifications() {
  const key = useScopedKey("verifications");
  return useQuery({
    queryKey: key,
    retry: false,
    queryFn: () => unwrap(api.GET("/api/v1/verification", { params: { query: { limit: 20 } } })),
  });
}

export function useVerification(verificationId: string | null) {
  const key = useScopedKey("verification", verificationId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(verificationId),
    queryFn: () =>
      unwrap(api.GET("/api/v1/verification/{verification_id}", { params: { path: { verification_id: verificationId! } } })),
  });
}

// ---- Reporting, audit logs & health (Sprint 3, Dev 3 routes) --------------------------------

export function useReports(filters: ReportFilters = {}, options: { enabled?: boolean } = {}) {
  const f = clean(filters);
  const key = useScopedKey("reports", f);
  return useQuery({
    queryKey: key,
    enabled: options.enabled ?? true,
    retry: false,
    queryFn: () =>
      listAll<Schemas["ReportResponse"]>((cursor) =>
        unwrap(api.GET("/api/v1/reports", { params: { query: { ...f, limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useReport(reportId: string | null) {
  const key = useScopedKey("report", reportId);
  return useQuery({
    queryKey: key,
    enabled: Boolean(reportId),
    retry: false,
    queryFn: () =>
      unwrap(api.GET("/api/v1/reports/{report_id}", { params: { path: { report_id: reportId! } } })),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status && isTerminalJob(status) ? false : 1500;
    },
    staleTime: 0,
  });
}

export function useCreateReport() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ body, idempotencyKey }: { body: Schemas["ReportCreateRequest"]; idempotencyKey: string }) =>
      unwrap(
        api.POST("/api/v1/reports", {
          params: { header: { "Idempotency-Key": idempotencyKey } },
          body,
        }),
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes("reports") || q.queryKey.includes("audit") });
    },
  });
}

export async function downloadReportArtifact(
  reportId: string,
  fallbackFormat: string = "json",
): Promise<{ blob: Blob; filename: string; sha256: string | null }> {
  const result = await api.GET("/api/v1/reports/{report_id}/download", {
    params: { path: { report_id: reportId } },
    parseAs: "blob",
  });
  const blob = await unwrap(Promise.resolve(result as { data?: unknown; error?: unknown; response: Response }));
  const disposition = result.response.headers.get("content-disposition") ?? "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const filename = match?.[1] ?? `cipheriq-report-${reportId}.${fallbackFormat}`;
  const sha256 = result.response.headers.get("x-cipheriq-sha256");
  return {
    blob: blob instanceof Blob ? blob : new Blob([String(blob)]),
    filename,
    sha256,
  };
}

export function useAuditLogs(filters: AuditFilters = {}, options: { enabled?: boolean } = {}) {
  const f = clean(filters);
  const key = useScopedKey("audit", f);
  return useQuery({
    queryKey: key,
    enabled: options.enabled ?? true,
    retry: false,
    queryFn: () =>
      listAll<Schemas["AuditLogEntry"]>((cursor) =>
        unwrap(api.GET("/api/v1/audit", { params: { query: { ...f, limit: LIST_PAGE_SIZE, cursor } } })),
      ),
  });
}

export function useHealthLive() {
  return useQuery({
    queryKey: ["health", "live"],
    queryFn: () => unwrap(api.GET("/health/live")),
    refetchInterval: 30_000,
  });
}

export function useHealthReady() {
  return useQuery({
    queryKey: ["health", "ready"],
    queryFn: () => unwrap(api.GET("/health/ready")),
    refetchInterval: 30_000,
  });
}

// ---- Sprint 3 (Dev 1): M04 anomaly engine + RISK-03 roadmap ----------------------------------
export function useMlModel() {
  const key = useScopedKey("ml-model");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/ml/model")) });
}

export function useMlModels() {
  const key = useScopedKey("ml-models");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/ml/models")) });
}

export function useMlAnomalies(captureId: string | null) {
  const key = useScopedKey("ml-anomalies", captureId);
  return useQuery({
    queryKey: key,
    queryFn: () =>
      unwrap(api.GET("/api/v1/ml/anomalies", { params: { query: { capture_id: captureId ?? undefined, limit: 200 } } })),
  });
}

export function useMlDrift() {
  const key = useScopedKey("ml-drift");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/ml/drift")) });
}

/** Admin-only rollback/roll-forward to a registered, hash-pinned model version (audited). */
export function useActivateModel() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ version, reason }: { version: string; reason: string }) =>
      unwrap(api.POST("/api/v1/ml/models/{version}/activate", { params: { path: { version } }, body: { reason } })),
    onSettled: () => {
      void queryClient.invalidateQueries({
        predicate: (q) => q.queryKey.some((k) => typeof k === "string" && k.startsWith("ml-")),
      });
    },
  });
}

export function useMigrationRoadmap() {
  const key = useScopedKey("risk-roadmap");
  return useQuery({ queryKey: key, queryFn: () => unwrap(api.GET("/api/v1/risk/roadmap")) });
}
