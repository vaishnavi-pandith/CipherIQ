import { Ban, CircleDot, Play, Radio, RefreshCw, ShieldCheck } from "lucide-react";
import { useId, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAgentRun, useAgentRuns, useAssets, useCancelAgentRun, useStartAgentRun } from "@/api/hooks";
import { ActionError } from "@/components/ActionError";
import { AgentFlowGraph } from "@/components/agents/AgentFlowGraph";
import { AgentStateBadge } from "@/components/agents/AgentStateBadge";
import { AgentStoryTimeline } from "@/components/agents/AgentStoryTimeline";
import { HashText } from "@/components/HashText";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useAgentRunEvents, type RunEventStream } from "@/lib/agentStream";
import {
  AGENT_ROLES,
  RUN_STAGES,
  activeRole,
  approvalRequests,
  deriveAgentStates,
  isTerminalRun,
  normalizeAgentName,
  normalizeStage,
  type AgentEvent,
} from "@/lib/agents";
import { LAB_SCOPE_ID, MOCK_SCOPE_ID } from "@/lib/constants";
import { USE_MOCKS } from "@/lib/env";
import { formatDateTime, humanize } from "@/lib/format";
import { useAuthStore } from "@/stores/authStore";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_OBJECTIVE = "Assess classical-only mail key establishment and propose hybrid PQC protection for confidential mail";
const FEED_LIMIT = 200;

export function AgentsPage() {
  // Remount on tenant switch so no run state from another tenant survives in component memory.
  const tenant = useAuthStore((s) => s.tenant);
  return <AgentsView key={tenant} />;
}

function AgentsView() {
  const [params, setParams] = useSearchParams();
  const rawRun = params.get("run");
  const runId = rawRun && UUID_RE.test(rawRun) ? rawRun : null;

  const run = useAgentRun(runId, isTerminalRun);
  const terminal = isTerminalRun(run.data);
  const stream = useAgentRunEvents(runId, { terminal });

  return (
    <section className="space-y-6">
      <PageHeader
        title="Agent Orchestration"
        description="Six LangGraph roles under a supervisor. Deterministic tools establish facts; every write goes through the approval gateway. The feed shows redacted tool calls and results, never model reasoning."
        actions={runId ? <StreamBadge stream={stream} /> : undefined}
      />

      <StartRunCard onStarted={(id) => setParams({ run: id })} hasRun={Boolean(runId)} />

      <RecentRunsCard activeRunId={runId} onSelect={(id) => setParams({ run: id })} />

      {rawRun && !runId && (
        <p role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-900">
          The run id in the address is not a valid UUID.
        </p>
      )}

      {runId && (
        <QueryState query={run} resource="agent run">
          {(detail) => <RunView runId={runId} detail={detail} stream={stream} terminal={terminal} />}
        </QueryState>
      )}
    </section>
  );
}

function StartRunCard({ onStarted, hasRun }: { onStarted: (runId: string) => void; hasRun: boolean }) {
  const assets = useAssets();
  const start = useStartAgentRun();
  const objectiveId = useId();
  const scopeId = useId();
  const [objective, setObjective] = useState(DEFAULT_OBJECTIVE);
  const [scope, setScope] = useState(USE_MOCKS ? MOCK_SCOPE_ID : LAB_SCOPE_ID);
  const [selected, setSelected] = useState<string[] | null>(null);
  // One key per intended run: a double click or retry returns the same run instead of starting two.
  const idempotencyKey = useRef(crypto.randomUUID());

  const assetItems = assets.data?.items ?? [];
  const chosen = selected ?? assetItems.slice(0, 1).map((a) => a.id);
  const valid = objective.trim().length >= 3 && chosen.length > 0 && UUID_RE.test(scope.trim());

  const submit = () => {
    if (!valid) return;
    start.mutate(
      { body: { objective: objective.trim(), target_asset_ids: chosen, scope_id: scope.trim() }, idempotencyKey: idempotencyKey.current },
      {
        onSuccess: (res) => {
          idempotencyKey.current = crypto.randomUUID();
          onStarted(res.run_id);
        },
      },
    );
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{hasRun ? "Start another investigation" : "Start an investigation"}</CardTitle>
          <CardDescription>Requires the analyst role (server-enforced). Targets are limited to assets in this tenant and the authorized scope.</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor={objectiveId} className="text-xs font-semibold text-[#475569]">
            Objective
          </label>
          <textarea
            id={objectiveId}
            value={objective}
            maxLength={500}
            rows={2}
            onChange={(e) => setObjective(e.target.value)}
            className="w-full rounded-xl border border-[#CBD8EC] bg-white px-3 py-2 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
          />
        </div>

        <fieldset className="space-y-1.5">
          <legend className="text-xs font-semibold text-[#475569]">Target assets</legend>
          <QueryState query={assets} resource="assets" skeletonRows={2} isEmpty={(d) => d.items.length === 0} emptyMessage="No assets in this tenant; upload a capture first.">
            {(d) => (
              <div className="flex flex-wrap gap-2">
                {d.items.map((a) => {
                  const checked = chosen.includes(a.id);
                  return (
                    <label
                      key={a.id}
                      className={`flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium ${
                        checked ? "border-[#0A66FF] bg-[#EEF4FF] text-[#0047B3]" : "border-[#CBD8EC] bg-white text-[#334155]"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => setSelected(checked ? chosen.filter((x) => x !== a.id) : [...chosen, a.id])}
                        className="accent-[#0A66FF]"
                      />
                      {a.hostname}
                    </label>
                  );
                })}
              </div>
            )}
          </QueryState>
        </fieldset>

        <div className="space-y-1.5">
          <label htmlFor={scopeId} className="text-xs font-semibold text-[#475569]">
            Authorized scope ID
          </label>
          <input
            id={scopeId}
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            aria-invalid={scope !== "" && !UUID_RE.test(scope.trim())}
            className="w-full max-w-md rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={submit} disabled={!valid || start.isPending}>
            <Play className="h-4 w-4" aria-hidden="true" />
            {start.isPending ? "Starting…" : "Start run"}
          </Button>
          {USE_MOCKS && <span className="text-xs text-amber-800">Mock mode: a scripted synthetic run, no LLM is called.</span>}
        </div>
        <ActionError error={start.error} action="Start run" />
      </CardContent>
    </Card>
  );
}

function RecentRunsCard({
  activeRunId,
  onSelect,
}: {
  activeRunId: string | null;
  onSelect: (runId: string) => void;
}) {
  const runs = useAgentRuns();
  const items = runs.data?.items ?? [];
  if (runs.isLoading || items.length === 0) return null;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Recent investigations ({runs.data?.total ?? items.length})</CardTitle>
          <CardDescription>Persisted runs for this tenant. Select any run to inspect its trace and proposed plan.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <Table aria-label="Recent investigations">
          <TableHeader>
            <TableRow>
              <TableHead>Objective</TableHead>
              <TableHead>Stage</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Started</TableHead>
              <TableHead>Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.slice(0, 8).map((r) => (
              <TableRow key={r.id} aria-current={r.id === activeRunId ? "true" : undefined}>
                <TableCell className="max-w-md truncate font-medium text-[#0B1A33]">{r.objective}</TableCell>
                <TableCell>{normalizeStage(r.stage)}</TableCell>
                <TableCell>{humanize(r.status)}</TableCell>
                <TableCell className="text-xs text-[#64748B]">{formatDateTime(r.created_at)}</TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant={r.id === activeRunId ? "default" : "secondary"}
                    onClick={() => onSelect(r.id)}
                  >
                    {r.id === activeRunId ? "Viewing" : "Open run"}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function StreamBadge({ stream }: { stream: RunEventStream }) {
  const labels: Record<RunEventStream["status"], string> = {
    idle: "Not connected",
    connecting: "Connecting…",
    live: "Live · WebSocket",
    polling: USE_MOCKS ? "Replaying · REST (mock)" : "Replaying · REST",
    reconnecting: `Reconnecting… (${stream.reconnects})`,
    closed: "Stream closed · run finished",
    error: "Stream error",
  };
  const tone =
    stream.status === "live" || stream.status === "polling"
      ? "bg-emerald-50 text-emerald-800 border-emerald-200"
      : stream.status === "error"
        ? "bg-rose-50 text-rose-800 border-rose-200"
        : stream.status === "reconnecting"
          ? "bg-amber-50 text-amber-900 border-amber-200"
          : "bg-white/90 text-[#334155] border-white";
  return (
    <span role="status" aria-live="polite" className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${tone}`}>
      <Radio className="h-3.5 w-3.5" aria-hidden="true" />
      {labels[stream.status]}
    </span>
  );
}

function StageTracker({ stage }: { stage: string }) {
  const current = normalizeStage(stage);
  const idx = (RUN_STAGES as readonly string[]).indexOf(current);
  const offPath = idx === -1;
  return (
    <div>
      <ol aria-label="Run stage" className="flex flex-wrap items-center gap-1.5">
        {RUN_STAGES.map((s, i) => {
          const state = offPath ? "pending" : i < idx ? "done" : i === idx ? "current" : "pending";
          return (
            <li
              key={s}
              aria-current={state === "current" ? "step" : undefined}
              className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
                state === "current"
                  ? "border-[#0A66FF] bg-[#0A66FF] text-white"
                  : state === "done"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                    : "border-[#E2EBF8] bg-white text-[#94A3B8]"
              }`}
            >
              {state === "done" && <span className="sr-only">completed: </span>}
              {humanize(s.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase())}
            </li>
          );
        })}
      </ol>
      {offPath && (
        <p className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-amber-200 bg-amber-50 px-3 py-1 text-xs font-semibold text-amber-900">
          <CircleDot className="h-3.5 w-3.5" aria-hidden="true" />
          Stage: {current}
        </p>
      )}
    </div>
  );
}

function RunView({
  runId,
  detail,
  stream,
  terminal,
}: {
  runId: string;
  detail: NonNullable<ReturnType<typeof useAgentRun>["data"]>;
  stream: RunEventStream;
  terminal: boolean;
}) {
  const events = stream.events;
  const states = useMemo(() => deriveAgentStates(events), [events]);
  const active = terminal ? null : activeRole(events);
  const approvals = useMemo(() => approvalRequests(events), [events]);
  const unknownAgents = useMemo(
    () => [...new Set(events.filter((e) => !normalizeAgentName(e.agent_name)).map((e) => e.agent_name))],
    [events],
  );
  const budget = detail.budget ?? {};
  const planIds = [...new Set([...(detail.plan_ids ?? []), ...approvals.map((a) => a.planId)])];

  return (
    <>
      <Card>
        <CardHeader>
          <div className="min-w-0">
            <CardTitle>Run {runId.slice(0, 8)}</CardTitle>
            <CardDescription className="break-words">{detail.objective}</CardDescription>
          </div>
          <CancelControl runId={runId} disabled={terminal} />
        </CardHeader>
        <CardContent className="space-y-4">
          <StageTracker stage={detail.stage} />
          <dl className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Status</dt>
              <dd className="font-semibold">{humanize(detail.status)}</dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Tool budget</dt>
              <dd className="font-mono">
                {String(budget.tool_calls_used ?? "?")} / {String(budget.tool_calls_max ?? budget.tool_calls ?? "?")}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Events received</dt>
              <dd className="font-mono">
                {events.length}
                {stream.recoveredReplays > 0 && <span className="ml-1 text-xs text-[#64748B]">({stream.recoveredReplays} gap{stream.recoveredReplays === 1 ? "" : "s"} refilled)</span>}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold uppercase text-[#64748B]">Started</dt>
              <dd className="text-xs">{formatDateTime(detail.created_at)}</dd>
            </div>
          </dl>

          {planIds.length > 0 && (
            <div className="rounded-xl border border-[#CBD8EC] bg-[#F8FAFF] p-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#0B1A33]">
                <ShieldCheck className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                Proposed plan awaiting a human decision
              </div>
              <ul className="mt-2 space-y-1.5">
                {planIds.map((id) => {
                  const req = approvals.find((a) => a.planId === id);
                  return (
                    <li key={id} className="flex flex-wrap items-center gap-2 text-sm">
                      <Link to={`/remediation?plan=${id}`} className="font-semibold text-[#0A66FF] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]">
                        Review plan {id.slice(0, 8)}
                      </Link>
                      {req?.planHash && <HashText value={req.planHash} label="plan_hash" />}
                    </li>
                  );
                })}
              </ul>
              <p className="mt-2 text-xs text-[#64748B]">Agents cannot execute changes. An approver must bind the exact plan_hash on the Remediation page.</p>
            </div>
          )}

          {stream.error && (
            <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-900">
              <span>Event replay failed: {stream.error}</span>
              <Button size="sm" variant="secondary" onClick={stream.resync}>
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Resync
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      <AgentStoryTimeline events={events} detail={detail} />

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Execution graph</CardTitle>
            <CardDescription>Node state comes only from persisted run events. The table below carries the same information.</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <AgentFlowGraph states={states} active={active} />
          <Table aria-label="Agent roles">
            <TableHeader>
              <TableRow>
                <TableHead>Role</TableHead>
                <TableHead>State</TableHead>
                <TableHead>Tool calls</TableHead>
                <TableHead>Last tool</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {AGENT_ROLES.map((r) => (
                <TableRow key={r.id} aria-current={active === r.id ? "true" : undefined}>
                  <TableCell className="font-medium">{r.label}</TableCell>
                  <TableCell>
                    <AgentStateBadge state={states[r.id].state} />
                  </TableCell>
                  <TableCell className="font-mono">{states[r.id].toolCalls}</TableCell>
                  <TableCell className="font-mono text-xs">{states[r.id].lastTool ?? "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {unknownAgents.length > 0 && (
            <p className="text-xs text-amber-800">Events from unrecognised agent names are shown in the feed only: {unknownAgents.join(", ")}.</p>
          )}
        </CardContent>
      </Card>

      <EventFeed events={events} />
    </>
  );
}

function CancelControl({ runId, disabled }: { runId: string; disabled: boolean }) {
  const cancel = useCancelAgentRun(runId);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const reasonId = useId();

  if (!open) {
    return (
      <Button variant="secondary" size="sm" disabled={disabled} onClick={() => setOpen(true)}>
        <Ban className="h-3.5 w-3.5" aria-hidden="true" />
        Cancel run
      </Button>
    );
  }
  return (
    <div className="w-full max-w-sm space-y-2">
      <label htmlFor={reasonId} className="text-xs font-semibold text-[#475569]">
        Reason for cancelling
      </label>
      <input
        id={reasonId}
        value={reason}
        maxLength={300}
        onChange={(e) => setReason(e.target.value)}
        className="w-full rounded-full border border-[#CBD8EC] px-3 py-1.5 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
      />
      <div className="flex gap-2">
        <Button
          variant="danger"
          size="sm"
          disabled={!reason.trim() || cancel.isPending}
          onClick={() => cancel.mutate(reason.trim(), { onSuccess: () => setOpen(false) })}
        >
          Confirm cancel
        </Button>
        <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
          Keep running
        </Button>
      </div>
      <ActionError error={cancel.error} action="Cancel" />
    </div>
  );
}

const EVENT_TONE: Record<string, string> = {
  completed: "bg-emerald-50 text-emerald-800",
  succeeded: "bg-emerald-50 text-emerald-800",
  denied: "bg-amber-50 text-amber-900",
  failed: "bg-rose-50 text-rose-800",
  cancelled: "bg-slate-100 text-slate-700",
  escalated: "bg-amber-50 text-amber-900",
};

function detailsText(details: Record<string, unknown> | undefined): string {
  if (!details || Object.keys(details).length === 0) return "";
  const text = JSON.stringify(details, null, 1);
  return text.length > 700 ? `${text.slice(0, 700)}…` : text;
}

function EventFeed({ events }: { events: readonly AgentEvent[] }) {
  const newestFirst = [...events].reverse().slice(0, FEED_LIMIT);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Tool call feed</CardTitle>
          <CardDescription>Redacted arguments and results as persisted by the tool gateway (no secrets, mail content or model reasoning). Newest first.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        {events.length === 0 ? (
          <p role="status" className="text-sm text-[#64748B]">
            Waiting for the first event…
          </p>
        ) : (
          <Table aria-label="Agent events">
            <TableHeader>
              <TableRow>
                <TableHead>Seq</TableHead>
                <TableHead>Agent</TableHead>
                <TableHead>Event</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {newestFirst.map((e) => {
                const text = detailsText(e.redacted_details);
                return (
                  <TableRow key={e.seq}>
                    <TableCell className="font-mono text-xs">{e.seq}</TableCell>
                    <TableCell className="whitespace-nowrap text-sm font-medium">{e.agent_name}</TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-xs">{e.event_type}</TableCell>
                    <TableCell className="font-mono text-xs">{e.tool_name ?? "—"}</TableCell>
                    <TableCell>
                      <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${EVENT_TONE[e.status.toLowerCase()] ?? "bg-[#EEF4FF] text-[#0047B3]"}`}>
                        {humanize(e.status)}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-[520px]">
                      {text.includes("[REDACTED") && (
                        <span className="mb-1 inline-block rounded bg-slate-100 px-1.5 text-[10px] font-bold uppercase text-slate-700">redacted</span>
                      )}
                      {text ? <pre className="whitespace-pre-wrap break-words font-mono text-[11px] leading-snug text-[#334155]">{text}</pre> : "—"}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        {events.length > FEED_LIMIT && <p className="mt-2 text-xs text-[#64748B]">Showing the newest {FEED_LIMIT} of {events.length} events.</p>}
      </CardContent>
    </Card>
  );
}
