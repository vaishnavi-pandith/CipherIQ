import { Activity, Database, Lock, ShieldCheck } from "lucide-react";
import { useId, useState } from "react";
import { useAuditLogs, useHealthLive, useHealthReady } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { StatusBadge } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LAB_SCOPE_ID, MOCK_SCOPE_ID } from "@/lib/constants";
import { USE_MOCKS } from "@/lib/env";
import { formatDateTime } from "@/lib/format";
import { useAuthStore } from "@/stores/authStore";

export function AdminPage() {
  const { tenant, role, actorId, tenantId } = useAuthStore();
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");

  const actionId = useId();
  const outcomeId = useId();
  const actorInputId = useId();

  const live = useHealthLive();
  const ready = useHealthReady();
  const auditLogs = useAuditLogs({
    action: actionFilter.trim() || undefined,
    outcome: outcomeFilter || undefined,
    actor_id: actorFilter.trim() || undefined,
  });

  const activeScope = LAB_SCOPE_ID || (USE_MOCKS ? MOCK_SCOPE_ID : "Configured via POST /captures or /reports");

  return (
    <section className="space-y-6">
      <PageHeader
        title="Administration & Audit Logs"
        description="System liveness and readiness checks, active tenant/scope boundaries, and redacted append-only audit history."
      />

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                API Liveness (/health/live)
              </CardTitle>
              <CardDescription>FastAPI control plane process status</CardDescription>
            </div>
            <StatusBadge
              status={live.data?.status === "ok" ? "verified" : live.isError ? "failed" : "unknown"}
              label={live.data?.status ?? (live.isPending ? "Checking" : "Unavailable")}
            />
          </CardHeader>
          <CardContent className="text-xs text-[#475569]">
            Version: <span className="font-mono font-semibold text-[#0B1A33]">{live.data?.version ?? "—"}</span>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                Database Readiness (/health/ready)
              </CardTitle>
              <CardDescription>PostgreSQL connection &amp; active mode</CardDescription>
            </div>
            <StatusBadge
              status={
                ready.data?.status === "ok"
                  ? "verified"
                  : ready.data?.status === "degraded"
                    ? "partial"
                    : ready.isError
                      ? "failed"
                      : "unknown"
              }
              label={ready.data?.status ?? (ready.isPending ? "Checking" : "Unavailable")}
            />
          </CardHeader>
          <CardContent className="space-y-1 text-xs text-[#475569]">
            <div>
              Database:{" "}
              <span className="font-mono font-semibold text-[#0B1A33]">
                {ready.data?.details?.database ?? ready.data?.details?.mode ?? "—"}
              </span>
            </div>
            <div>
              Console mode:{" "}
              <span className="font-semibold text-[#0B1A33]">
                {USE_MOCKS ? "Synthetic Mock Mode" : "Live Control Plane"}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                Active Context &amp; Scope
              </CardTitle>
              <CardDescription>Server-authoritative JWT claims</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-1 text-xs text-[#475569]">
            <div>
              Tenant: <span className="font-semibold text-[#0B1A33]">{tenant}</span>{" "}
              <span className="font-mono text-[11px]">({tenantId ?? "resolving"})</span>
            </div>
            <div>
              Actor / Role: <span className="font-mono text-[#0B1A33]">{actorId ?? `${role}@${tenant}.local`}</span> ({role})
            </div>
            <div>
              Default scope: <span className="font-mono text-[11px] text-[#0B1A33]">{activeScope}</span>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
              Redacted Append-Only Audit Log
            </CardTitle>
            <CardDescription>
              Sensitive keys (private keys, tokens, passwords, mail bodies, chain-of-thought) are scrubbed server-side before serialization.
            </CardDescription>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
              role === "auditor"
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-amber-200 bg-amber-50 text-amber-900"
            }`}
          >
            Requires auditor{role === "auditor" ? " (you)" : ` · you are ${role}`}
          </span>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="space-y-1">
              <label htmlFor={actionId} className="text-xs font-semibold text-[#475569]">
                Action exact match
              </label>
              <input
                id={actionId}
                value={actionFilter}
                onChange={(e) => setActionFilter(e.target.value)}
                placeholder="e.g. report.generated"
                className="w-full rounded-full border border-[#CBD8EC] px-3 py-1.5 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor={outcomeId} className="text-xs font-semibold text-[#475569]">
                Outcome
              </label>
              <select
                id={outcomeId}
                value={outcomeFilter}
                onChange={(e) => setOutcomeFilter(e.target.value)}
                className="w-full rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 text-xs font-semibold focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              >
                <option value="">All outcomes</option>
                <option value="succeeded">Succeeded</option>
                <option value="allowed">Allowed</option>
                <option value="accepted">Accepted</option>
                <option value="denied">Denied</option>
                <option value="failed">Failed</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor={actorInputId} className="text-xs font-semibold text-[#475569]">
                Actor ID
              </label>
              <input
                id={actorInputId}
                value={actorFilter}
                onChange={(e) => setActorFilter(e.target.value)}
                placeholder="e.g. auditor@tenant-a.local"
                className="w-full rounded-full border border-[#CBD8EC] px-3 py-1.5 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
            </div>
          </div>

          <QueryState
            query={auditLogs}
            resource="audit logs"
            isEmpty={(d) => d.items.length === 0}
            emptyMessage="No audit log entries match these filters for this tenant."
          >
            {(d) => (
              <>
                <Table aria-label="Audit logs">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Timestamp</TableHead>
                      <TableHead>Actor</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Resource</TableHead>
                      <TableHead>Outcome</TableHead>
                      <TableHead>Correlation ID</TableHead>
                      <TableHead>Redacted Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.items.map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell className="text-xs">{formatDateTime(entry.created_at)}</TableCell>
                        <TableCell className="font-mono text-xs">{entry.actor_id}</TableCell>
                        <TableCell className="font-mono text-xs font-semibold">{entry.action}</TableCell>
                        <TableCell className="font-mono text-xs text-[#475569]">{entry.resource}</TableCell>
                        <TableCell>
                          <StatusBadge
                            status={
                              entry.outcome === "denied" || entry.outcome === "failed"
                                ? "failed"
                                : entry.outcome === "succeeded" || entry.outcome === "allowed"
                                  ? "verified"
                                  : "partial"
                            }
                            label={entry.outcome}
                          />
                        </TableCell>
                        <TableCell className="font-mono text-xs text-[#475569]">
                          {entry.correlation_id}
                        </TableCell>
                        <TableCell className="max-w-xs">
                          <code className="block break-all rounded bg-[#F8FAFF] p-1.5 font-mono text-[11px] text-[#334155]">
                            {JSON.stringify(entry.details ?? {})}
                          </code>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {d.truncated && <TruncationNotice shown={d.items.length} total={d.total} />}
              </>
            )}
          </QueryState>
        </CardContent>
      </Card>
    </section>
  );
}
