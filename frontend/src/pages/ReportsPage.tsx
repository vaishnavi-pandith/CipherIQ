import { Download, FileCheck2, FileText, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { Schemas } from "@/api/client";
import { downloadReportArtifact, isTerminalJob, useCreateReport, useReport, useReports } from "@/api/hooks";
import { ActionError } from "@/components/ActionError";
import { HashText } from "@/components/HashText";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LAB_SCOPE_ID, MOCK_SCOPE_ID } from "@/lib/constants";
import { USE_MOCKS } from "@/lib/env";
import { formatBytes, formatDateTime, formatPercent, humanize } from "@/lib/format";
import { useAuthStore } from "@/stores/authStore";

type Report = Schemas["ReportResponse"];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function RoleBadge() {
  const role = useAuthStore((s) => s.role);
  const ok = role === "auditor";
  return (
    <span
      className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
        ok ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-amber-200 bg-amber-50 text-amber-900"
      }`}
    >
      Requires auditor{ok ? " (you)" : ` · you are ${role}`}
    </span>
  );
}

export function ReportsPage() {
  const tenant = useAuthStore((s) => s.tenant);
  return <ReportsView key={tenant} />;
}

function ReportsView() {
  const defaultScope = LAB_SCOPE_ID || (USE_MOCKS ? MOCK_SCOPE_ID : "");
  const [scopeId, setScopeId] = useState(defaultScope);
  const [format, setFormat] = useState<"json" | "html" | "pdf">("json");
  const [snapshotLabel, setSnapshotLabel] = useState("");
  const [formatFilter, setFormatFilter] = useState("");
  const [activeReportId, setActiveReportId] = useState<string | null>(null);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<unknown>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const idempotencyKey = useRef(crypto.randomUUID());

  const scopeInputId = useId();
  const formatInputId = useId();
  const labelInputId = useId();
  const filterFormatId = useId();

  const createReport = useCreateReport();
  const reports = useReports(formatFilter ? { format: formatFilter } : {});
  const polledReport = useReport(activeReportId);
  const inspectId = selectedReportId ?? activeReportId ?? reports.data?.items?.[0]?.id ?? null;
  const inspected = useReport(inspectId);

  useEffect(() => {
    const r = polledReport.data;
    if (r && isTerminalJob(r.status)) {
      setSelectedReportId(r.id);
      void reports.refetch();
    }
  }, [polledReport.data, reports]);

  const validScope = UUID_RE.test(scopeId.trim());
  const activePolling = Boolean(activeReportId && (!polledReport.data || !isTerminalJob(polledReport.data.status)));

  const handleGenerate = () => {
    if (!validScope) return;
    createReport.mutate(
      {
        body: {
          scope_id: scopeId.trim(),
          format,
          snapshot_label: snapshotLabel.trim() || null,
        },
        idempotencyKey: idempotencyKey.current,
      },
      {
        onSuccess: (res) => {
          idempotencyKey.current = crypto.randomUUID();
          setActiveReportId(res.report_id);
          setSelectedReportId(res.report_id);
        },
      },
    );
  };

  const handleDownload = async (report: Report) => {
    setDownloadError(null);
    setDownloadingId(report.id);
    try {
      const { blob, filename } = await downloadReportArtifact(report.id, report.format);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setDownloadError(err);
    } finally {
      setDownloadingId(null);
    }
  };

  const detail: Report | undefined = useMemo(() => {
    if (inspected.data) return inspected.data;
    return reports.data?.items.find((r) => r.id === inspectId);
  }, [inspected.data, reports.data, inspectId]);

  return (
    <section className="space-y-6">
      <PageHeader
        title="Forensic Reports & Evidence Manifest"
        description="Generate immutable assessment snapshots exported as canonical JSON, XSS-escaped HTML, and SSRF-hardened PDF with SHA-256 evidence manifests."
      />

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Generate immutable snapshot report</CardTitle>
            <CardDescription>
              Captures assets, sessions, findings, 5-dimension posture, remediation provenance, residual risks, and SHA-256 custody manifest.
            </CardDescription>
          </div>
          <RoleBadge />
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-3">
            <div className="space-y-1.5">
              <label htmlFor={scopeInputId} className="text-xs font-semibold text-[#475569]">
                Authorized scope UUID
              </label>
              <input
                id={scopeInputId}
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                placeholder="e.g. aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
                aria-invalid={scopeId.length > 0 && !validScope}
                className="w-full rounded-full border border-[#CBD8EC] px-3 py-2 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
              {!validScope && (
                <p className="text-xs text-rose-700">Enter a valid authorized scope UUID to generate a report.</p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor={formatInputId} className="text-xs font-semibold text-[#475569]">
                Export format
              </label>
              <select
                id={formatInputId}
                value={format}
                onChange={(e) => setFormat(e.target.value as "json" | "html" | "pdf")}
                className="w-full rounded-full border border-[#CBD8EC] bg-white px-3 py-2 text-sm font-medium focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              >
                <option value="json">JSON (canonical immutable snapshot)</option>
                <option value="html">HTML (self-contained, escaped)</option>
                <option value="pdf">PDF (WeasyPrint / external fetch disabled)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor={labelInputId} className="text-xs font-semibold text-[#475569]">
                Snapshot label (optional)
              </label>
              <input
                id={labelInputId}
                value={snapshotLabel}
                maxLength={128}
                onChange={(e) => setSnapshotLabel(e.target.value)}
                placeholder="e.g. Eval 3 post-remediation snapshot"
                className="w-full rounded-full border border-[#CBD8EC] px-3 py-2 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button
              disabled={!validScope || createReport.isPending || activePolling}
              onClick={handleGenerate}
            >
              <FileCheck2 className="h-4 w-4" aria-hidden="true" />
              Generate report
            </Button>
            {activeReportId && polledReport.data && (
              <span role="status" className="text-xs font-medium text-[#334155]">
                Report {polledReport.data.id.slice(0, 8)}: {humanize(polledReport.data.status)}
                {polledReport.data.renderer ? ` (${polledReport.data.renderer})` : ""}
              </span>
            )}
          </div>
          <ActionError error={createReport.error} action="Report generation" />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Generated reports</CardTitle>
            <CardDescription>Tenant-scoped report artifacts verified by SHA-256 on download.</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <label htmlFor={filterFormatId} className="text-xs font-semibold text-[#475569]">
              Format
            </label>
            <select
              id={filterFormatId}
              value={formatFilter}
              onChange={(e) => setFormatFilter(e.target.value)}
              className="rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 text-xs font-semibold focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
            >
              <option value="">All formats</option>
              <option value="json">JSON</option>
              <option value="html">HTML</option>
              <option value="pdf">PDF</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <ActionError error={downloadError} action="Report download" />
          <QueryState
            query={reports}
            resource="reports"
            isEmpty={(d) => d.items.length === 0}
            emptyMessage="No reports generated yet for this tenant."
          >
            {(d) => (
              <>
                <Table aria-label="Generated reports">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Format</TableHead>
                      <TableHead>Label</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Artifact SHA-256</TableHead>
                      <TableHead>Size</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead>Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.items.map((r) => (
                      <TableRow key={r.id} className={inspectId === r.id ? "bg-[#F5F8FF]" : undefined}>
                        <TableCell>
                          <span className="rounded-full border border-[#CBD8EC] bg-white px-2 py-0.5 font-mono text-xs font-bold uppercase text-[#0B1A33]">
                            {r.format}
                          </span>
                        </TableCell>
                        <TableCell className="text-sm font-medium">
                          {r.snapshot_label || <span className="text-[#64748B]">Standard snapshot</span>}
                        </TableCell>
                        <TableCell>
                          <StatusBadge
                            status={
                              r.status === "completed"
                                ? "verified"
                                : r.status === "failed"
                                  ? "failed"
                                  : "partial"
                            }
                            label={humanize(r.status)}
                          />
                        </TableCell>
                        <TableCell>
                          {r.object_sha256 ? (
                            <HashText value={r.object_sha256} label="report sha256" />
                          ) : (
                            <span className="text-xs text-[#64748B]">Pending</span>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          {typeof r.size_bytes === "number" ? formatBytes(r.size_bytes) : "—"}
                        </TableCell>
                        <TableCell className="text-xs">{formatDateTime(r.created_at)}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-2">
                            <Button
                              size="sm"
                              variant={inspectId === r.id ? "default" : "secondary"}
                              onClick={() => setSelectedReportId(r.id)}
                              aria-label={`Inspect manifest for ${r.format} report ${r.id.slice(0, 8)}`}
                            >
                              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                              Manifest
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={r.status !== "completed" || downloadingId === r.id}
                              onClick={() => void handleDownload(r)}
                              aria-label={`Download ${r.format} report ${r.id.slice(0, 8)}`}
                            >
                              <Download className="h-3.5 w-3.5" aria-hidden="true" />
                              Download
                            </Button>
                          </div>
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

      {detail && <EvidenceDrilldownCard report={detail} />}
    </section>
  );
}

function EvidenceDrilldownCard({ report }: { report: Report }) {
  const summary = (report.snapshot_summary ?? {}) as Record<string, unknown>;
  const postureAfter = summary.posture_after as Record<string, unknown> | undefined;
  const versions = summary.versions as Record<string, unknown> | undefined;
  const residual = Array.isArray(summary.residual_risks)
    ? (summary.residual_risks as Array<Record<string, unknown>>)
    : [];
  const standards = Array.isArray(summary.standards_mappings)
    ? (summary.standards_mappings as Array<Record<string, unknown>>)
    : [];
  const limitations = Array.isArray(summary.limitations)
    ? summary.limitations.map(String)
    : [];
  const manifest = report.evidence_manifest ?? [];

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Evidence &amp; Provenance Drilldown — {report.id.slice(0, 8)}</CardTitle>
          <CardDescription>
            Format: {report.format.toUpperCase()} · Renderer: {report.renderer ?? "pending"} · Mode:{" "}
            {String(summary.execution_mode ?? "unknown")}
          </CardDescription>
        </div>
        {report.object_sha256 && <HashText value={report.object_sha256} label="snapshot sha256" />}
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="grid gap-4 md:grid-cols-4">
          <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3">
            <div className="text-xs font-semibold text-[#64748B]">Captures</div>
            <div className="mt-1 text-xl font-bold">{String(summary.captures_count ?? 0)}</div>
          </div>
          <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3">
            <div className="text-xs font-semibold text-[#64748B]">Observed Sessions</div>
            <div className="mt-1 text-xl font-bold">{String(summary.sessions_count ?? 0)}</div>
          </div>
          <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3">
            <div className="text-xs font-semibold text-[#64748B]">Findings</div>
            <div className="mt-1 text-xl font-bold">{String(summary.findings_count ?? 0)}</div>
          </div>
          <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3">
            <div className="text-xs font-semibold text-[#64748B]">Posture &amp; Coverage</div>
            <div className="mt-1 flex items-center gap-2">
              <StatusBadge status={toVerificationStatus(String(postureAfter?.overall_status ?? "unknown"))} />
              <span className="text-xs font-semibold text-[#334155]">
                {typeof postureAfter?.coverage_ratio === "number"
                  ? formatPercent(postureAfter.coverage_ratio)
                  : "0%"}
              </span>
            </div>
          </div>
        </div>

        {versions && (
          <div className="rounded-xl border border-[#E2EBF8] p-3 text-xs text-[#334155]">
            <span className="font-semibold text-[#0B1A33]">Pinned versions: </span>
            software {String(versions.software_version ?? "—")} · rules {String(versions.rules_version ?? "—")} ·
            weights {String(versions.risk_weights_version ?? "—")} · knowledge {String(versions.knowledge_base_version ?? "—")}
          </div>
        )}

        <div>
          <h3 className="mb-2 flex items-center gap-1.5 text-sm font-semibold text-[#0B1A33]">
            <Lock className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
            SHA-256 Evidence Manifest ({manifest.length})
          </h3>
          {manifest.length === 0 ? (
            <p className="text-sm text-[#475569]">No capture or verification artifacts recorded in this snapshot.</p>
          ) : (
            <Table aria-label="Evidence manifest">
              <TableHeader>
                <TableRow>
                  <TableHead>Evidence ID</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>SHA-256</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>Storage Locator</TableHead>
                  <TableHead>Actor</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {manifest.map((item) => (
                  <TableRow key={item.evidence_id}>
                    <TableCell className="font-mono text-xs">{item.evidence_id}</TableCell>
                    <TableCell className="text-xs">{humanize(item.artifact_type)}</TableCell>
                    <TableCell>
                      <HashText value={item.sha256} label="evidence sha256" />
                    </TableCell>
                    <TableCell className="text-xs">{formatBytes(item.size_bytes)}</TableCell>
                    <TableCell className="font-mono text-xs text-[#475569]">{item.storage_locator}</TableCell>
                    <TableCell className="text-xs">{item.actor}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-4">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold text-amber-950">
              <ShieldAlert className="h-4 w-4 text-amber-700" aria-hidden="true" />
              Residual Risks ({residual.length})
            </h3>
            {residual.length === 0 ? (
              <p className="mt-2 text-xs text-amber-900">No open classical transport findings recorded.</p>
            ) : (
              <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-amber-950">
                {residual.map((r, i) => (
                  <li key={i}>
                    <span className="font-mono font-semibold">{String(r.rule_id)}</span>:{" "}
                    {String(r.reason ?? "Remains open")}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold text-[#0B1A33]">
              <ShieldCheck className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
              Standards Mapping (Non-Attestation)
            </h3>
            <ul className="mt-2 space-y-1.5 text-xs text-[#334155]">
              {standards.map((st, i) => (
                <li key={i}>
                  <span className="font-semibold text-[#0B1A33]">{String(st.standard)}</span>{" "}
                  ({String(st.status)}) — {String(st.section ?? "")}
                </li>
              ))}
            </ul>
            {limitations.length > 0 && (
              <p className="mt-2 border-t border-[#E2EBF8] pt-2 text-[11px] text-[#475569]">
                {limitations[0]}
              </p>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
