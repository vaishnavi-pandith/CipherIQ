import { AlertOctagon, Info } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Schemas } from "@/api/client";
import { useQuantumReadiness, useRiskPosture } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { UnknownField } from "@/components/UnknownField";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DIMENSION_LABELS } from "@/lib/constants";
import { formatDateTime, formatPercent, humanize } from "@/lib/format";

type Dimension = Schemas["DimensionScore"];

interface ChartRow {
  label: string;
  /** null = no observed checks: no bar is drawn (never 0, never 100). */
  score: number | null;
  coveragePct: number | null;
  unknown: boolean;
}

export function dimensionLabel(d: string): string {
  return DIMENSION_LABELS[d] ?? humanize(d);
}

export function toChartRows(dimensions: Dimension[]): ChartRow[] {
  return dimensions.map((d) => ({
    label: dimensionLabel(d.dimension),
    score: d.score ?? null,
    coveragePct: d.coverage_ratio > 0 ? Math.round(d.coverage_ratio * 100) : null,
    unknown: d.score === null || d.score === undefined,
  }));
}

function DimensionTick(props: { x?: number | string; y?: number | string; payload?: { value: string }; rows: ChartRow[] }) {
  const { payload, rows } = props;
  const x = Number(props.x ?? 0);
  const y = Number(props.y ?? 0);
  const row = rows.find((r) => r.label === payload?.value);
  return (
    <g transform={`translate(${x},${y})`}>
      <text x={-8} y={-2} textAnchor="end" fill="#e2e8f0" fontSize={12}>
        {payload?.value}
      </text>
      {row?.unknown && (
        <text x={-8} y={12} textAnchor="end" fill="#cbd5e1" fontSize={11}>
          Unknown: no observed checks
        </text>
      )}
    </g>
  );
}

export function QuantumPage() {
  const posture = useRiskPosture();
  const readiness = useQuantumReadiness();

  return (
    <section className="space-y-6">
      <PageHeader
        title="Quantum Posture"
        description="Five independently scored dimensions with evidence coverage. Unknown checks never earn pass credit, and no aggregate score is published while a required dimension is unknown."
      />

      <QueryState query={posture} resource="risk posture" skeletonRows={6}>
        {(p) => <PosturePanel posture={p} />}
      </QueryState>

      <QueryState query={readiness} resource="quantum readiness" skeletonRows={4}>
        {(r) => <ReadinessPanel readiness={r} />}
      </QueryState>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Info className="h-4 w-4 text-slate-400" aria-hidden="true" />
            <CardTitle>Assumptions & residual risk</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <ul className="list-disc space-y-1.5 pl-5 text-sm text-slate-300">
            <li>Modern TLS is not post-quantum: TLS 1.3 with X25519 passes transport checks but remains classical key establishment.</li>
            <li>Classical key exchange is an exposure indicator for harvest-now-decrypt-later, not evidence that interception occurred.</li>
            <li>Applying message-level PQC improves content protection but does not close an open classical-transport finding; they are verified independently.</li>
            <li>The time until a cryptographically relevant quantum computer is uncertain; urgency is scenario-based (confidentiality lifetime + migration time), not a predicted date.</li>
            <li>Passive captures cannot see encrypted TLS 1.3 certificates; those checks stay Unknown until endpoint or authorized active-probe evidence exists.</li>
          </ul>
        </CardContent>
      </Card>
    </section>
  );
}

function PosturePanel({ posture }: { posture: Schemas["RiskPostureResponse"] }) {
  const dimensions = posture.dimensions ?? [];
  const rows = toChartRows(dimensions);
  const unknownCount = rows.filter((r) => r.unknown).length;
  const overrides = posture.critical_overrides ?? [];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card>
          <CardContent className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-400">Overall status</div>
            <StatusBadge status={toVerificationStatus(posture.overall_status)} label={humanize(posture.overall_status)} />
            <p className="text-xs text-slate-400">
              {unknownCount > 0
                ? `No definitive aggregate score: ${unknownCount} of ${rows.length} dimensions have no observed checks.`
                : "All dimensions have observed checks."}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-400">Evidence coverage</div>
            <div className="text-2xl font-semibold text-white">{formatPercent(posture.coverage_ratio)}</div>
            <p className="text-xs text-slate-400">Observed weight ÷ applicable weight across all checks.</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-400">Assessed</div>
            <div className="text-sm text-slate-100">{formatDateTime(posture.assessed_at)}</div>
            <p className="font-mono text-xs text-slate-400">
              <UnknownField value={posture.assessment_id} reason="No persisted assessment yet" />
            </p>
          </CardContent>
        </Card>
      </div>

      {overrides.length > 0 && (
        <div role="alert" className="flex items-start gap-3 rounded-md border border-rose-700/70 bg-rose-950/50 p-4 text-sm text-rose-100">
          <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <div className="font-semibold">Critical policy override</div>
            <p className="mt-1">
              These violations override any high dimension score:{" "}
              {overrides.map((o) => (
                <span key={o} className="mr-1 rounded bg-rose-900/70 px-1.5 py-0.5 font-mono text-xs">
                  {o}
                </span>
              ))}
            </p>
          </div>
        </div>
      )}

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Readiness by dimension</CardTitle>
            <CardDescription>Score (0–100) and evidence coverage. Dimensions without observed checks draw no bar.</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Visual only (aria-hidden, no keyboard layer): the table below is the accessible equivalent. */}
          <figure aria-label="Bar chart of readiness score and coverage per dimension; the same data is in the table below">
            <div className="h-72 w-full" aria-hidden="true">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart layout="vertical" data={rows} margin={{ left: 16, right: 24, top: 8, bottom: 8 }} barGap={2} accessibilityLayer={false}>
                  <CartesianGrid stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} stroke="#94a3b8" fontSize={12} />
                  <YAxis type="category" dataKey="label" width={210} tick={(t) => <DimensionTick {...t} rows={rows} />} interval={0} />
                  <Tooltip
                    cursor={{ fill: "rgba(148,163,184,0.08)" }}
                    contentStyle={{ background: "#0f172a", border: "1px solid #334155", fontSize: 12 }}
                    formatter={(value, name) => (value === null || value === undefined ? ["Unknown", name] : [value, name])}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="score" name="Score" fill="#22d3ee" radius={[0, 3, 3, 0]} />
                  <Bar dataKey="coveragePct" name="Coverage %" fill="#64748b" radius={[0, 3, 3, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </figure>

          <Table>
            <TableCaption>Per-dimension scores. Unknown means no observed checks, not a pass or a fail.</TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Dimension</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Score</TableHead>
                <TableHead>Coverage</TableHead>
                <TableHead>Unobserved fields</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {dimensions.map((d) => (
                <TableRow key={d.dimension}>
                  <TableCell className="font-medium">{dimensionLabel(d.dimension)}</TableCell>
                  <TableCell>
                    <StatusBadge status={toVerificationStatus(d.status)} />
                  </TableCell>
                  <TableCell>
                    <UnknownField value={d.score} reason="No observed checks" render={(v) => `${v} / 100`} />
                  </TableCell>
                  <TableCell>{formatPercent(d.coverage_ratio)}</TableCell>
                  <TableCell className="text-xs text-slate-300">
                    {(d.unknown_fields ?? []).length ? (d.unknown_fields ?? []).join(", ") : "—"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

function hndlStatus(status: string): { status: "failed" | "verified" | "unknown" | "partial"; label: string } {
  switch (status) {
    case "exposed":
      return { status: "failed", label: "HNDL exposed" };
    case "mitigated":
      return { status: "verified", label: "HNDL mitigated" };
    case "partial":
      return { status: "partial", label: "HNDL partially mitigated" };
    default:
      return { status: "unknown", label: `HNDL ${humanize(status)}` };
  }
}

function ReadinessPanel({ readiness }: { readiness: Schemas["QuantumReadinessResponse"] }) {
  const hndl = hndlStatus(readiness.hndl_exposure_status);
  const roadmap = readiness.roadmap ?? [];
  const deps = readiness.dependencies ?? [];
  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Harvest-now-decrypt-later exposure</CardTitle>
            <CardDescription>Based on classical key establishment, missing message-level PQC and confidentiality lifetime.</CardDescription>
          </div>
          <StatusBadge status={hndl.status} label={hndl.label} />
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <div>
            <span className="text-slate-400">Confidentiality horizon: </span>
            <UnknownField value={readiness.confidentiality_horizon_years} reason="No asset lifetime recorded" render={(v) => `${v} years`} />
          </div>
          <div>
            <h3 className="mb-1 font-semibold text-slate-100">Classical dependencies</h3>
            {deps.length === 0 ? (
              <p className="text-slate-400">No classical dependencies recorded.</p>
            ) : (
              <ul className="list-disc space-y-1 pl-5 text-slate-300">
                {deps.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Phased migration roadmap</CardTitle>
            <CardDescription>Ordered by priority; each phase lists the controls it addresses.</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {roadmap.length === 0 ? (
            <p className="text-sm text-slate-400">No roadmap yet: it is generated once findings exist.</p>
          ) : (
            <ol className="space-y-3">
              {roadmap.map((phase) => (
                <li key={phase.phase} className="rounded-md border border-slate-800 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-slate-200">{phase.phase}</span>
                    <span className="text-sm font-medium text-slate-100">{phase.title}</span>
                    <span className="text-xs uppercase tracking-wide text-slate-400">· {phase.priority}</span>
                  </div>
                  {(phase.target_controls ?? []).length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {(phase.target_controls ?? []).map((c) => (
                        <span key={c} className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                          {c}
                        </span>
                      ))}
                    </div>
                  )}
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
