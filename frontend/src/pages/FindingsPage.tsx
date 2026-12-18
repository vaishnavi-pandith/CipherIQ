import { Network, SearchCode } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import type { Schemas } from "@/api/client";
import { useAssets, useFindings, type FindingFilters } from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { SeverityBadge } from "@/components/SeverityBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { UnknownField } from "@/components/UnknownField";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Sheet } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SEVERITIES } from "@/lib/constants";
import { formatDateTime, formatPercent, humanize } from "@/lib/format";
import { explainRule } from "@/lib/plainLanguage";
import { RULE_CATALOG } from "@/lib/rules";

type Finding = Schemas["FindingResponse"];

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));

interface RouteState {
  assetId?: string;
  sessionId?: string;
}

function distinct(values: (string | null | undefined)[]): string[] {
  return [...new Set(values.filter((v): v is string => Boolean(v)))].sort();
}

function FilterSelect({
  label,
  value,
  options,
  onChange,
  format = humanize,
}: {
  label: string;
  value: string;
  options: string[];
  onChange: (v: string) => void;
  format?: (v: string) => string;
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-xs font-semibold text-[#475569]">
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-xl border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 text-sm text-[#0B1A33] focus-visible:border-[#0A66FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]/30"
      >
        <option value="">All</option>
        {options.map((o) => (
          <option key={o} value={o}>
            {format(o)}
          </option>
        ))}
      </select>
    </div>
  );
}

export function FindingsPage() {
  const location = useLocation();
  const routeState = (location.state as RouteState | null) ?? {};
  const [filters, setFilters] = useState<FindingFilters>({
    asset_id: routeState.assetId,
    session_id: routeState.sessionId,
  });
  const [openId, setOpenId] = useState<string | null>(null);

  // Unfiltered query provides option lists from real data (no invented enums); filters apply server-side.
  const all = useFindings({});
  const filtered = useFindings(filters);
  const assets = useAssets();

  const hostnames = useMemo(
    () => new Map((assets.data?.items ?? []).map((a) => [a.id, a.hostname])),
    [assets.data],
  );
  const options = useMemo(() => {
    const items = all.data?.items ?? [];
    return {
      severity: distinct(items.map((f) => f.severity)).sort((a, b) => (SEVERITY_RANK[a] ?? 99) - (SEVERITY_RANK[b] ?? 99)),
      status: distinct(items.map((f) => f.status)),
      category: distinct(items.map((f) => f.category)),
      rule_id: distinct(items.map((f) => f.rule_id)),
    };
  }, [all.data]);

  const set = (key: keyof FindingFilters) => (value: string) =>
    setFilters((prev) => ({ ...prev, [key]: value || undefined }));
  const scoped = Boolean(filters.asset_id || filters.session_id);
  const open = filtered.data?.items.find((f) => f.id === openId) ?? null;

  return (
    <section className="space-y-6">
      <PageHeader
        title="Findings"
        description="Rule-backed cryptographic findings with versioned rules, evidence locators and recommendations. Findings with missing evidence carry an explicit unknown reason."
      />
      <Card>
        <CardHeader>
          <CardTitle>Filters</CardTitle>
          {scoped && (
            <Button variant="ghost" size="sm" onClick={() => setFilters((p) => ({ ...p, asset_id: undefined, session_id: undefined }))}>
              Clear {filters.asset_id ? "asset" : "session"} scope
            </Button>
          )}
        </CardHeader>
        <CardContent className="flex flex-wrap gap-4">
          <FilterSelect label="Severity" value={filters.severity ?? ""} options={options.severity} onChange={set("severity")} format={(v) => v.toUpperCase()} />
          <FilterSelect label="Status" value={filters.status ?? ""} options={options.status} onChange={set("status")} />
          <FilterSelect label="Category" value={filters.category ?? ""} options={options.category} onChange={set("category")} />
          <FilterSelect label="Rule" value={filters.rule_id ?? ""} options={options.rule_id} onChange={set("rule_id")} format={(v) => v} />
          {filters.asset_id && (
            <p className="self-end text-xs text-[#64748B]">
              Asset: <span className="font-medium text-[#0B1A33]">{hostnames.get(filters.asset_id) ?? filters.asset_id}</span>
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <QueryState
            query={filtered}
            resource="findings"
            isEmpty={(d) => d.items.length === 0}
            emptyMessage="No findings match these filters for the active tenant."
          >
            {(data) => (
              <>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Severity</TableHead>
                      <TableHead>Rule</TableHead>
                      <TableHead>Category</TableHead>
                      <TableHead>Asset</TableHead>
                      <TableHead>Observed</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>
                        <span className="sr-only">Actions</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((f) => (
                      <TableRow key={f.id}>
                        <TableCell>
                          <SeverityBadge severity={f.severity} />
                        </TableCell>
                        <TableCell>
                          <span className="font-mono text-xs font-semibold text-[#0B1A33]">{f.rule_id}</span>
                          <span className="ml-1 text-xs text-[#64748B]">v{f.rule_version}</span>
                          {f.unknown_reason && <div className="text-xs font-medium text-amber-800">Has unknowns</div>}
                        </TableCell>
                        <TableCell>{humanize(f.category)}</TableCell>
                        <TableCell className="text-xs">
                          <UnknownField value={f.asset_id ? hostnames.get(f.asset_id) ?? f.asset_id : null} reason="No asset linked" />
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs">{formatDateTime(f.observed_at)}</TableCell>
                        <TableCell>{formatPercent(f.confidence)}</TableCell>
                        <TableCell>{humanize(f.status)}</TableCell>
                        <TableCell>
                          <Button variant="secondary" size="sm" onClick={() => setOpenId(f.id)} aria-label={`Details for ${f.rule_id}`}>
                            Details
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
                {data.truncated && <TruncationNotice shown={data.items.length} total={data.total} />}
              </>
            )}
          </QueryState>
        </CardContent>
      </Card>

      <FindingSheet finding={open} hostname={open?.asset_id ? hostnames.get(open.asset_id) : undefined} onClose={() => setOpenId(null)} />
    </section>
  );
}

function FindingSheet({ finding, hostname, onClose }: { finding: Finding | null; hostname?: string; onClose: () => void }) {
  const navigate = useNavigate();
  const rule = finding ? RULE_CATALOG[finding.rule_id] : undefined;
  const plain = finding ? explainRule(finding.rule_id) : null;
  return (
    <Sheet
      open={Boolean(finding)}
      onOpenChange={(o) => !o && onClose()}
      title={finding ? `${finding.rule_id} (v${finding.rule_version})` : "Finding"}
      description={rule?.condition ?? "Rule description not in the local catalogue."}
    >
      {finding && (
        <div className="space-y-5 text-sm">
          {plain && (
            <div className="rounded-xl border border-[#BFD6FF] bg-[#EEF4FF]/70 p-3.5">
              <div className="font-bold text-[#0B1A33]">{plain.headline}</div>
              <p className="mt-1 text-xs text-[#334155]">{plain.summary}</p>
              <p className="mt-1.5 font-mono text-[11px] text-[#64748B]">
                Technical detail: {plain.technicalLabel}
              </p>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span className="font-medium text-[#0B1A33]">{humanize(finding.category)}</span>
            <span className="text-[#64748B]">· {humanize(finding.status)}</span>
            <span className="text-[#64748B]">· confidence {formatPercent(finding.confidence)}</span>
          </div>

          {finding.unknown_reason && (
            <div role="note" className="rounded-xl border border-slate-200 bg-[#F8FAFF] p-3.5">
              <div className="mb-1 text-xs font-bold uppercase tracking-wide text-[#475569]">Unknown / limitation</div>
              <p className="text-[#0B1A33]">{finding.unknown_reason}</p>
            </div>
          )}

          {finding.rule_id === "KEX_CLASSICAL" && (
            <p className="rounded-xl border border-orange-200 bg-orange-50 p-3.5 text-orange-950">
              Classical key establishment is a harvest-now-decrypt-later <em>exposure indicator</em>, not evidence that interception occurred. Urgency depends on the asset&apos;s confidentiality lifetime and whether message-level PQC is applied.
            </p>
          )}

          <dl className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-2">
            <dt className="font-medium text-[#64748B]">Asset</dt>
            <dd><UnknownField value={hostname ?? finding.asset_id} reason="No asset linked" /></dd>
            <dt className="font-medium text-[#64748B]">Observed</dt>
            <dd>{formatDateTime(finding.observed_at)}</dd>
            <dt className="font-medium text-[#64748B]">Visibility</dt>
            <dd>{humanize(finding.visibility)}</dd>
            <dt className="font-medium text-[#64748B]">Evidence basis</dt>
            <dd><UnknownField value={rule?.evidence} reason="Rule not in local catalogue" /></dd>
          </dl>

          <div>
            <h3 className="mb-1 font-semibold text-[#0B1A33]">Evidence</h3>
            {(finding.evidence_ids ?? []).length === 0 ? (
              <p className="text-[#64748B]">No evidence references recorded.</p>
            ) : (
              <ul className="space-y-1">
                {(finding.evidence_ids ?? []).map((e) => (
                  <li key={e} className="break-all font-mono text-xs text-[#334155]">{e}</li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h3 className="mb-1 font-semibold text-[#0B1A33]">Recommendations</h3>
            {(finding.recommendation_ids ?? []).length === 0 ? (
              <p className="text-[#64748B]">No recommendations linked.</p>
            ) : (
              <ul className="flex flex-wrap gap-2">
                {(finding.recommendation_ids ?? []).map((r) => (
                  <li key={r} className="rounded-full border border-[#CBD8EC] bg-[#EEF4FF] px-2.5 py-0.5 font-mono text-xs font-medium text-[#0A66FF]">{r}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="flex flex-wrap gap-2 border-t border-[#EDF2FA] pt-4">
            {finding.session_id && (
              <Button variant="secondary" size="sm" onClick={() => navigate("/forensics", { state: { sessionId: finding.session_id } })}>
                <SearchCode className="h-3.5 w-3.5" aria-hidden="true" /> Open session evidence
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => navigate("/graph", { state: { templateId: "finding_evidence", params: { finding_id: finding.id } } })}
            >
              <Network className="h-3.5 w-3.5" aria-hidden="true" /> Explore evidence graph
            </Button>
          </div>
        </div>
      )}
    </Sheet>
  );
}
