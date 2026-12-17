import { CheckCircle2, CircleDashed, Lock, Route } from "lucide-react";
import type { Schemas } from "@/api/client";
import { useMigrationRoadmap } from "@/api/hooks";
import { QueryState } from "@/components/QueryState";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime, humanize } from "@/lib/format";

type Item = Schemas["RoadmapItem"];

const STATUS_STYLE: Record<string, { label: string; className: string; Icon: typeof Lock }> = {
  ready: { label: "Ready", className: "bg-[#EEF4FF] text-[#0047B3] border-[#C7D8F5]", Icon: CircleDashed },
  blocked: { label: "Blocked", className: "bg-[#FFF4E0] text-[#7A4B00] border-[#F3D19C]", Icon: Lock },
  completed: { label: "Completed", className: "bg-[#EAF7EF] text-[#16653A] border-[#BFE5CD]", Icon: CheckCircle2 },
  not_applicable: { label: "Not applicable", className: "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]", Icon: CircleDashed },
};

function StatusPill({ status }: { status: string }) {
  const s = STATUS_STYLE[status] ?? STATUS_STYLE.not_applicable;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${s.className}`}>
      <s.Icon className="h-3 w-3" aria-hidden="true" />
      {s.label}
    </span>
  );
}

function RoadmapItemCard({ item: raw }: { item: Item }) {
  const item = {
    ...raw,
    hostnames: raw.hostnames ?? [],
    rationale: raw.rationale ?? [],
    closes_rules: raw.closes_rules ?? [],
    mosca_scenarios: raw.mosca_scenarios ?? [],
    prerequisites: raw.prerequisites ?? [],
  };
  const blockers = item.prerequisites.filter((p) => !p.satisfied);
  const exposed = item.mosca_scenarios.filter((m) => m.exposed).map((m) => `${m.threat_years_scenario}y`);
  return (
    <li className="space-y-2 rounded-lg border border-[#DCE6F5] bg-white p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-[#475569]">#{item.rank}</span>
        <span className="font-semibold text-[#0B1A33]">{item.title}</span>
        <StatusPill status={item.status} />
      </div>
      {item.hostnames.length > 0 && (
        <p className="text-[#334155]">
          {item.hostnames.slice(0, 4).join(", ")}
          {item.hostnames.length > 4 ? ` +${item.hostnames.length - 4} more` : ""}
        </p>
      )}
      {item.rationale.length > 0 && (
        <ul className="list-disc space-y-0.5 pl-5 text-[#334155]">
          {item.rationale.slice(0, 3).map((r) => <li key={r}>{r}</li>)}
        </ul>
      )}
      <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs text-[#475569]">
        {blockers.length > 0 && (
          <>
            <dt className="font-medium">Waiting on</dt>
            <dd>{blockers.map((b) => b.action_id).join(", ")}</dd>
          </>
        )}
        {item.closes_rules.length > 0 && (
          <>
            <dt className="font-medium">Closes</dt>
            <dd className="font-mono">{item.closes_rules.join(", ")}</dd>
          </>
        )}
        <dt className="font-medium">Owner · effort</dt>
        <dd>{humanize(item.owner_role)} · {item.effort_estimate}</dd>
        {item.mosca_scenarios.length > 0 && (
          <>
            <dt className="font-medium">HNDL exposure</dt>
            <dd>{exposed.length > 0 ? `exposed if a CRQC arrives within ${exposed.join(" / ")}` : "not exposed in the modelled scenarios"}</dd>
          </>
        )}
        <dt className="font-medium">Rollback</dt>
        <dd>{item.rollback}</dd>
      </dl>
    </li>
  );
}

/** RISK-03: phased, dependency-aware migration roadmap built from open findings and evidence. */
export function MigrationRoadmap() {
  const roadmap = useMigrationRoadmap();
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Route className="h-4 w-4 text-[#0047B3]" aria-hidden="true" />
          <div>
            <CardTitle>Migration roadmap</CardTitle>
            <CardDescription>
              Ordered by dependency, then exposure. Nothing here executes on its own; every change still goes through the approval gate.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState
          query={roadmap}
          resource="migration roadmap"
          skeletonRows={4}
          isEmpty={(r) => r.phases.every((p) => (p.items ?? []).length === 0)}
          emptyMessage="No assets assessed yet. Upload a capture to build the roadmap."
        >
          {(r) => (
            <div className="space-y-5">
              <p className="text-sm text-[#334155]">
                HNDL exposure: <strong className="text-[#0B1A33]">{humanize(r.hndl_exposure_status)}</strong> · scenarios{" "}
                {r.threat_scenarios_years.map((y) => `${y}y`).join(" / ")} · generated {formatDateTime(r.generated_at)}
              </p>
              <ol className="space-y-5">
                {r.phases.filter((p) => (p.items ?? []).length > 0).map((phase) => (
                  <li key={phase.phase} className="space-y-2">
                    <h3 className="text-sm font-semibold text-[#0B1A33]">
                      Phase {phase.phase}: {phase.name}
                      <span className="block text-xs font-normal text-[#475569]">{phase.goal}</span>
                    </h3>
                    <ul className="grid gap-3 lg:grid-cols-2">
                      {(phase.items ?? []).map((item) => <RoadmapItemCard key={item.action_id} item={item} />)}
                    </ul>
                  </li>
                ))}
              </ol>
              <div className="rounded-md bg-[#F8FAFF] px-3 py-2 text-xs text-[#475569]">
                <p className="font-semibold text-[#334155]">Invariants</p>
                <ul className="list-disc pl-5">
                  {r.invariants.map((i) => <li key={i}>{i}</li>)}
                </ul>
              </div>
            </div>
          )}
        </QueryState>
      </CardContent>
    </Card>
  );
}
