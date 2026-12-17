import { ArrowRight } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useAssets, useFindings, useQuantumReadiness, useRiskPosture } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SEVERITIES } from "@/lib/constants";
import { formatDateTime, formatPercent, humanize } from "@/lib/format";

function Tile({ title, children, to }: { title: string; children: ReactNode; to: string }) {
  return (
    <Card className="relative flex flex-col overflow-hidden transition hover:border-[#0A66FF]/40">
      <div aria-hidden="true" className="h-1 w-full bg-gradient-to-r from-[#0A66FF] to-[#4CC9FF]" />
      <CardContent className="flex flex-1 flex-col gap-2.5">
        <div className="text-xs font-bold uppercase tracking-wider text-[#64748B]">{title}</div>
        <div className="flex-1">{children}</div>
        <Link
          to={to}
          className="inline-flex items-center gap-1 self-start rounded-full text-xs font-semibold text-[#0A66FF] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]"
        >
          Open <span className="sr-only">{title}</span>
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </CardContent>
    </Card>
  );
}

export function OverviewPage() {
  const assets = useAssets();
  const findings = useFindings({ status: "open" });
  const posture = useRiskPosture();
  const readiness = useQuantumReadiness();

  return (
    <section className="space-y-6">
      <PageHeader
        title="Security Overview"
        description="Mail assets, open cryptographic findings, quantum posture coverage and HNDL exposure for the active tenant."
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Tile title="Assets" to="/assets">
          <QueryState query={assets} resource="assets" skeletonRows={1}>
            {(d) => (
              <>
                <div className="text-4xl font-bold tracking-tight tabular-nums text-[#0B1A33]">{d.total ?? d.items.length}</div>
                <p className="mt-1 text-xs text-[#64748B]">mail servers and endpoints in scope</p>
              </>
            )}
          </QueryState>
        </Tile>

        <Tile title="Open findings" to="/findings">
          <QueryState query={findings} resource="findings" skeletonRows={1}>
            {(d) => {
              const counts = SEVERITIES.map((s) => [s, d.items.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0);
              return (
                <>
                  <div className="text-4xl font-bold tracking-tight tabular-nums text-[#0B1A33]">{d.total ?? d.items.length}</div>
                  <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Open findings by severity">
                    {counts.map(([s, n]) => (
                      <li key={s} className="inline-flex items-center gap-1 text-xs font-medium text-[#334155]">
                        <SeverityBadge severity={s} /> {n}
                      </li>
                    ))}
                  </ul>
                  {d.truncated && <p className="mt-1.5 text-xs font-medium text-amber-800">Counts cover the first {d.items.length} rows only.</p>}
                </>
              );
            }}
          </QueryState>
        </Tile>

        <Tile title="Quantum posture" to="/quantum">
          <QueryState query={posture} resource="posture" skeletonRows={1}>
            {(p) => {
              const unknown = (p.dimensions ?? []).filter((d) => d.score === null || d.score === undefined).length;
              return (
                <div className="space-y-1.5">
                  <StatusBadge status={toVerificationStatus(p.overall_status)} label={humanize(p.overall_status)} />
                  <p className="text-sm font-semibold text-[#0B1A33]">Coverage {formatPercent(p.coverage_ratio)}</p>
                  <p className="text-xs text-[#64748B]">
                    {unknown > 0 ? `${unknown} dimension(s) unknown: no aggregate score` : "All dimensions observed"}
                  </p>
                  {(p.critical_overrides ?? []).length > 0 && (
                    <p className="text-xs font-semibold text-rose-700">Critical override: {(p.critical_overrides ?? []).join(", ")}</p>
                  )}
                </div>
              );
            }}
          </QueryState>
        </Tile>

        <Tile title="HNDL exposure" to="/quantum">
          <QueryState query={readiness} resource="readiness" skeletonRows={1}>
            {(r) => (
              <div className="space-y-1.5">
                <StatusBadge
                  status={r.hndl_exposure_status === "exposed" ? "failed" : r.hndl_exposure_status === "mitigated" ? "verified" : "unknown"}
                  label={humanize(r.hndl_exposure_status)}
                />
                <p className="text-xs text-[#64748B]">
                  {r.confidentiality_horizon_years !== null && r.confidentiality_horizon_years !== undefined
                    ? `${r.confidentiality_horizon_years}-year confidentiality horizon`
                    : "Confidentiality horizon unknown"}
                </p>
              </div>
            )}
          </QueryState>
        </Tile>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Most recent open findings</CardTitle>
          <Link to="/findings" className="text-xs font-semibold text-[#0A66FF] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]">
            All findings
          </Link>
        </CardHeader>
        <CardContent>
          <QueryState query={findings} resource="findings" isEmpty={(d) => d.items.length === 0} emptyMessage="No open findings for this tenant.">
            {(d) => (
              <ul className="divide-y divide-[#EDF2FA]">
                {d.items.slice(0, 5).map((f) => (
                  <li key={f.id} className="flex flex-wrap items-center gap-3 py-2.5 text-sm">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-xs font-semibold text-[#0B1A33]">{f.rule_id}</span>
                    <span className="text-[#475569]">{humanize(f.category)}</span>
                    <span className="ml-auto text-xs text-[#64748B]">{formatDateTime(f.observed_at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </QueryState>
        </CardContent>
      </Card>
    </section>
  );
}
