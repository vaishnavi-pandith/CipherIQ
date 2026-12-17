import { useState } from "react";
import { Brain, Info, RotateCcw } from "lucide-react";
import type { Schemas } from "@/api/client";
import { useActivateModel, useCaptures, useMlAnomalies, useMlDrift, useMlModel, useMlModels } from "@/api/hooks";
import { ActionError } from "@/components/ActionError";
import { HashText } from "@/components/HashText";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, formatPercent, humanize } from "@/lib/format";
import { useAuthStore } from "@/stores/authStore";

type Anomaly = Schemas["SessionAnomaly"];
type Verdict = Anomaly["verdict"];

interface Rates {
  precision: number;
  recall: number;
  fpr: number;
  f1?: number;
  pr_auc?: number;
  fpr_seen_topologies?: number;
  per_family_recall?: Record<string, number | { recall: number }>;
}

const VERDICT_STYLE: Record<Verdict, { label: string; className: string }> = {
  anomalous: { label: "Anomalous", className: "bg-[#FDECEC] text-[#9B1C1C] border-[#F5C2C2]" },
  borderline: { label: "Borderline", className: "bg-[#FFF4E0] text-[#7A4B00] border-[#F3D19C]" },
  normal: { label: "Normal", className: "bg-[#EAF7EF] text-[#16653A] border-[#BFE5CD]" },
  insufficient_evidence: { label: "Insufficient evidence", className: "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]" },
};

const FAMILY_LABELS: Record<string, string> = {
  mitm_tls_relay: "Interception relay (TLS latency)",
  starttls_strip: "STARTTLS stripping",
  downgrade_probe_burst: "Legacy-TLS probe burst",
  hndl_bulk_harvest: "Harvest-now-decrypt-later bulk pull",
  pqc_downgrade: "Hybrid PQC → classical downgrade",
};
const UNSEEN = new Set(["hndl_bulk_harvest", "pqc_downgrade"]);

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const style = VERDICT_STYLE[verdict];
  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-semibold ${style.className}`}>{style.label}</span>;
}

function familyRecall(value: number | { recall: number } | undefined): number | null {
  if (value === undefined) return null;
  return typeof value === "number" ? value : value.recall;
}

function ModelCardPanel() {
  const model = useMlModel();
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Active model</CardTitle>
          <CardDescription>Hash-pinned JSON artifact; the server refuses to score with anything else.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState query={model} resource="anomaly model">
          {(m) => {
            const holdout = (m.metrics as { holdout?: Rates }).holdout;
            return (
              <div className="space-y-3 text-sm">
                <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5">
                  <dt className="font-medium text-[#475569]">Version</dt>
                  <dd className="font-mono font-semibold text-[#0B1A33]">{m.version}</dd>
                  <dt className="font-medium text-[#475569]">Artifact SHA-256</dt>
                  <dd><HashText value={m.sha256} label="model sha256" /></dd>
                  <dt className="font-medium text-[#475569]">Feature set</dt>
                  <dd>{m.feature_set} · {m.views.length} view{m.views.length === 1 ? "" : "s"} · schema {m.feature_schema_version}</dd>
                  <dt className="font-medium text-[#475569]">Threshold</dt>
                  <dd>{formatPercent(m.threshold)} baseline percentile (± {formatPercent(m.borderline_band)} borderline band), chosen on validation</dd>
                  <dt className="font-medium text-[#475569]">Activated</dt>
                  <dd>
                    {m.activation.activated_by
                      ? `${formatDateTime(m.activation.activated_at)} by ${m.activation.activated_by}: “${m.activation.reason}”`
                      : "Registry default"}
                  </dd>
                </dl>
                {holdout && (
                  <p className="rounded-md bg-[#EEF4FF] px-3 py-2 text-[#0B1A33]">
                    Holdout (fresh seed, evaluated once): recall <strong>{formatPercent(holdout.recall)}</strong>, precision{" "}
                    <strong>{formatPercent(holdout.precision)}</strong>, false-positive rate on known networks{" "}
                    <strong>{formatPercent(holdout.fpr_seen_topologies ?? holdout.fpr)}</strong>, PR-AUC{" "}
                    <strong>{holdout.pr_auc?.toFixed(2)}</strong>.
                  </p>
                )}
                <p className="flex gap-2 text-[#475569]">
                  <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{m.intended_use}</span>
                </p>
                <ul className="list-disc space-y-1 pl-5 text-[#475569]">
                  {m.limitations.map((l) => <li key={l}>{l}</li>)}
                </ul>
              </div>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}

function EvaluationPanel() {
  const model = useMlModel();
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>ML vs deterministic rules (holdout)</CardTitle>
          <CardDescription>
            Rules answer “is this configuration non-compliant?”; the model answers “is this behaviour unusual?”. Both run; neither replaces the other.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState query={model} resource="evaluation">
          {(m) => {
            const metrics = m.metrics as { holdout?: Rates; baseline_rules_high?: Rates };
            const h = metrics.holdout;
            const r = metrics.baseline_rules_high;
            if (!h || !r) return <p className="text-sm text-[#475569]">No evaluation recorded for this model.</p>;
            const families = Object.keys(FAMILY_LABELS);
            return (
              <div className="space-y-4">
                <Table>
                  <TableCaption className="sr-only">Detection rates on the holdout split</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Detector</TableHead>
                      <TableHead className="text-right">Recall</TableHead>
                      <TableHead className="text-right">Precision</TableHead>
                      <TableHead className="text-right">False-positive rate</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow>
                      <TableCell>Rules (critical/high findings)</TableCell>
                      <TableCell className="text-right">{formatPercent(r.recall)}</TableCell>
                      <TableCell className="text-right">{formatPercent(r.precision)}</TableCell>
                      <TableCell className="text-right">{formatPercent(r.fpr)}</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell className="font-semibold">{m.version}</TableCell>
                      <TableCell className="text-right font-semibold">{formatPercent(h.recall)}</TableCell>
                      <TableCell className="text-right font-semibold">{formatPercent(h.precision)}</TableCell>
                      <TableCell className="text-right font-semibold">
                        {formatPercent(h.fpr)}
                        {h.fpr_seen_topologies !== undefined && (
                          <span className="block text-xs font-normal text-[#475569]">{formatPercent(h.fpr_seen_topologies)} on known networks</span>
                        )}
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
                <Table>
                  <TableCaption className="sr-only">Recall by anomaly family</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Anomaly family</TableHead>
                      <TableHead className="text-right">Rules</TableHead>
                      <TableHead className="text-right">Model</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {families.map((f) => (
                      <TableRow key={f}>
                        <TableCell>
                          {FAMILY_LABELS[f]}
                          {UNSEEN.has(f) && <span className="ml-2 rounded bg-[#EEF4FF] px-1.5 py-0.5 text-xs font-semibold text-[#0047B3]">never seen before test</span>}
                        </TableCell>
                        <TableCell className="text-right">{formatPercent(familyRecall(r.per_family_recall?.[f]))}</TableCell>
                        <TableCell className="text-right font-semibold">{formatPercent(familyRecall(h.per_family_recall?.[f]))}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                <p className="text-xs text-[#475569]">
                  Synthetic cyber-range data. These numbers show the pipeline is leakage-free and that behavioural signals add detection the rules cannot; they are not a claim about real-world rates.
                </p>
              </div>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}

function LifecyclePanel() {
  const models = useMlModels();
  const role = useAuthStore((s) => s.role);
  const activate = useActivateModel();
  const [version, setVersion] = useState("");
  const [reason, setReason] = useState("");
  const isAdmin = role === "admin";
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Model lifecycle</CardTitle>
          <CardDescription>Registered versions only. Retraining is offline and reviewed; switching here is instant and audited.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState query={models} resource="model versions">
          {(list) => (
            <div className="space-y-4">
              <Table>
                <TableCaption className="sr-only">Registered model versions</TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Version</TableHead>
                    <TableHead>Summary</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {list.models.map((m) => (
                    <TableRow key={m.version}>
                      <TableCell className="font-mono">{m.version}</TableCell>
                      <TableCell className="text-sm text-[#334155]">{m.summary}</TableCell>
                      <TableCell>{m.active ? <span className="font-semibold text-[#16653A]">Active</span> : <span className="text-[#475569]">Available</span>}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {isAdmin ? (
                <form
                  className="flex flex-wrap items-end gap-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (version && reason.trim().length >= 8) activate.mutate({ version, reason: reason.trim() });
                  }}
                >
                  <label className="flex flex-col gap-1 text-sm font-medium text-[#334155]">
                    Switch to version
                    <select
                      className="rounded-md border border-[#CBD5E1] bg-white px-2 py-1.5"
                      value={version}
                      onChange={(e) => setVersion(e.target.value)}
                    >
                      <option value="">Choose…</option>
                      {list.models.filter((m) => !m.active).map((m) => <option key={m.version} value={m.version}>{m.version}</option>)}
                    </select>
                  </label>
                  <label className="flex min-w-64 flex-1 flex-col gap-1 text-sm font-medium text-[#334155]">
                    Reason (audited, 8+ characters)
                    <input
                      className="rounded-md border border-[#CBD5E1] px-2 py-1.5"
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="e.g. rollback drill after drift alert"
                    />
                  </label>
                  <Button type="submit" disabled={!version || reason.trim().length < 8 || activate.isPending}>
                    <RotateCcw className="mr-1.5 h-4 w-4" aria-hidden="true" />
                    {activate.isPending ? "Switching…" : "Activate version"}
                  </Button>
                </form>
              ) : (
                <p className="text-sm text-[#475569]">Only the <strong>admin</strong> role can roll models back or forward.</p>
              )}
              <ActionError error={activate.error} action="Model activation" />
              {activate.data && (
                <p role="status" className="text-sm text-[#16653A]">
                  Now serving {activate.data.version} (previously {activate.data.previous_version ?? "registry default"}).
                </p>
              )}
            </div>
          )}
        </QueryState>
      </CardContent>
    </Card>
  );
}

function Explanation({ item: raw }: { item: Anomaly }) {
  const item = {
    ...raw,
    view_scores: raw.view_scores ?? [],
    top_deviations: raw.top_deviations ?? [],
    missing_features: raw.missing_features ?? [],
  };
  return (
    <section aria-label="Anomaly explanation" className="space-y-3 rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <VerdictBadge verdict={item.verdict} />
        <span className="font-mono text-xs text-[#334155]">{item.stream_id}</span>
      </div>
      <p className="text-[#0B1A33]">{item.verdict_reason}</p>
      {item.view_scores.length > 0 && (
        <div className="space-y-1.5">
          <h4 className="font-semibold text-[#0B1A33]">How unusual is each view?</h4>
          {item.view_scores.map((v) => (
            <div key={v.view} className="grid grid-cols-[minmax(0,14rem)_1fr_3.5rem] items-center gap-2">
              <span className="truncate text-[#334155]" title={v.label}>{humanize(v.view)}{v.novel_value ? " (never-seen value)" : ""}</span>
              <span className="h-2 rounded bg-[#E2E8F0]" aria-hidden="true">
                <span
                  className={`block h-2 rounded ${v.score >= item.threshold ? "bg-[#B91C1C]" : "bg-[#0A66FF]"}`}
                  style={{ width: `${Math.round(v.score * 100)}%` }}
                />
              </span>
              <span className="text-right tabular-nums text-[#0B1A33]">{formatPercent(v.score)}</span>
            </div>
          ))}
        </div>
      )}
      {item.top_deviations.length > 0 ? (
        <Table>
          <TableCaption className="sr-only">Signals that differ from the baseline</TableCaption>
          <TableHeader>
            <TableRow>
              <TableHead>Signal</TableHead>
              <TableHead className="text-right">Observed</TableHead>
              <TableHead className="text-right">Baseline</TableHead>
              <TableHead className="text-right">Deviation</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {item.top_deviations.map((d) => (
              <TableRow key={d.feature}>
                <TableCell>
                  <span className="font-medium text-[#0B1A33]">{d.label}</span>
                  <span className="block text-xs text-[#475569]">{d.description}</span>
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {d.unit === "flag" ? (d.value >= 0.5 ? "present" : "absent") : `${d.value} ${d.unit}`}
                  {d.ratio_to_baseline ? <span className="block text-xs text-[#475569]">×{d.ratio_to_baseline} baseline</span> : null}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {d.baseline_kind === "rate" ? `${formatPercent(d.baseline ?? 0)} of sessions` : `median ${d.baseline ?? "—"}`}
                </TableCell>
                <TableCell className="text-right tabular-nums">{d.deviation.toFixed(1)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : (
        <p className="text-[#475569]">No single signal stands out from the baseline.</p>
      )}
      {item.missing_features.length > 0 && (
        <p className="text-[#475569]">
          Not observable for this session (imputed and flagged, never guessed): {item.missing_features.map(humanize).join(", ")}. Coverage {formatPercent(item.coverage)}.
        </p>
      )}
      {item.recommended_action === "request_more_evidence" && (
        <p className="rounded-md bg-[#FFF4E0] px-3 py-2 text-[#7A4B00]">
          Next step: request an authorized active probe of this server. The model never triggers an action itself.
        </p>
      )}
      <p className="text-xs text-[#475569]">{item.disclaimer}</p>
      <p className="text-xs text-[#475569]">
        Scored by <span className="font-mono">{item.model_version}</span> · <HashText value={item.model_sha256} chars={10} label="scoring model sha256" />
      </p>
    </section>
  );
}

function AnomaliesPanel() {
  const captures = useCaptures();
  const [captureId, setCaptureId] = useState<string | null>(null);
  const anomalies = useMlAnomalies(captureId);
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Session anomalies</CardTitle>
          <CardDescription>Ranked most unusual first. Scores are baseline percentiles in the session's most unusual view.</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <label className="flex flex-col gap-1 text-sm font-medium text-[#334155] sm:max-w-md">
          Capture
          <select
            className="rounded-md border border-[#CBD5E1] bg-white px-2 py-1.5"
            value={captureId ?? ""}
            onChange={(e) => {
              setCaptureId(e.target.value || null);
              setSelected(null);
            }}
          >
            <option value="">All captures</option>
            {(captures.data?.items ?? []).map((c) => <option key={c.id} value={c.id}>{c.filename}</option>)}
          </select>
        </label>
        <QueryState query={anomalies} resource="anomaly scores" isEmpty={(d) => d.items.length === 0} emptyMessage="No parsed sessions yet. Upload a capture on the Forensics page.">
          {(data) => {
            const current = data.items.find((i) => i.session_id === selected) ?? null;
            return (
              <div className="space-y-4">
                <p className="flex flex-wrap gap-2 text-sm" aria-label="Verdict counts">
                  {(Object.keys(VERDICT_STYLE) as Verdict[]).map((v) => (
                    <span key={v} className="inline-flex items-center gap-1.5">
                      <VerdictBadge verdict={v} /> <span className="tabular-nums text-[#0B1A33]">{data.counts?.[v] ?? 0}</span>
                    </span>
                  ))}
                </p>
                <Table>
                  <TableCaption className="sr-only">Sessions scored by the anomaly model</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Session</TableHead>
                      <TableHead>Protocol</TableHead>
                      <TableHead>Verdict</TableHead>
                      <TableHead className="text-right">Score</TableHead>
                      <TableHead>Driving view</TableHead>
                      <TableHead>Top signal</TableHead>
                      <TableHead><span className="sr-only">Actions</span></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.slice(0, 50).map((item) => (
                      <TableRow key={item.session_id} aria-selected={item.session_id === selected}>
                        <TableCell className="font-mono text-xs">{item.stream_id}</TableCell>
                        <TableCell>{item.protocol}</TableCell>
                        <TableCell><VerdictBadge verdict={item.verdict} /></TableCell>
                        <TableCell className="text-right tabular-nums">{item.score === null || item.score === undefined ? "—" : formatPercent(item.score)}</TableCell>
                        <TableCell>{item.driving_view ? humanize(item.driving_view) : "—"}</TableCell>
                        <TableCell className="text-sm">{item.top_deviations?.[0]?.label ?? "—"}</TableCell>
                        <TableCell>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => setSelected(item.session_id === selected ? null : item.session_id)}
                            aria-label={`Explain session ${item.stream_id}`}
                          >
                            {item.session_id === selected ? "Hide" : "Explain"}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {current && <Explanation item={current} />}
              </div>
            );
          }}
        </QueryState>
      </CardContent>
    </Card>
  );
}

function DriftPanel() {
  const drift = useMlDrift();
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Drift monitor</CardTitle>
          <CardDescription>Population stability (PSI) of recent sessions against the training baseline.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState query={drift} resource="drift">
          {(d) => (
            <div className="space-y-3 text-sm">
              <p className="text-[#0B1A33]">
                Status <strong>{humanize(d.status)}</strong> over {d.sessions_considered} session{d.sessions_considered === 1 ? "" : "s"}
                {d.status === "insufficient_data" ? ` (needs ${d.min_sessions})` : ""}. Flag rate {formatPercent(d.flag_rate)} vs{" "}
                {formatPercent(d.expected_benign_flag_rate)} expected on benign validation traffic.
              </p>
              {(d.features ?? []).length > 0 && (
                <Table>
                  <TableCaption className="sr-only">Feature drift</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Feature</TableHead>
                      <TableHead className="text-right">PSI</TableHead>
                      <TableHead>Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(d.features ?? []).slice(0, 6).map((f) => (
                      <TableRow key={f.feature}>
                        <TableCell>{f.label}</TableCell>
                        <TableCell className="text-right tabular-nums">{f.psi?.toFixed(3) ?? "—"}</TableCell>
                        <TableCell>{humanize(f.status)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
              <p className="text-xs text-[#475569]">PSI ≥ 0.25 means the network no longer looks like training: expect more false positives and plan a reviewed retrain.</p>
            </div>
          )}
        </QueryState>
      </CardContent>
    </Card>
  );
}

export function MlPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Anomaly intelligence"
        description="Behavioural anomaly detection on mail sessions (M04). A flag asks for more evidence; it never changes the risk score or triggers an action."
        actions={<Brain className="h-6 w-6 text-[#0047B3]" aria-hidden="true" />}
      />
      <div className="grid gap-6 xl:grid-cols-2">
        <ModelCardPanel />
        <EvaluationPanel />
      </div>
      <AnomaliesPanel />
      <div className="grid gap-6 xl:grid-cols-2">
        <DriftPanel />
        <LifecyclePanel />
      </div>
    </div>
  );
}
