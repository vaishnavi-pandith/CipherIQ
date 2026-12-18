import { CheckCircle2, Clock, FileCheck2, Play, RotateCcw, ShieldCheck, ShieldX, Undo2 } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { Schemas } from "@/api/client";
import {
  isTerminalJob,
  useCreateRemediationPlan,
  useDecideApproval,
  useExecutePlan,
  useFindings,
  useJob,
  useRemediationPlan,
  useRemediationPlans,
  useTriggerVerification,
  useVerification,
} from "@/api/hooks";
import { ActionError } from "@/components/ActionError";
import { KeyValueList } from "@/components/KeyValueList";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, humanize } from "@/lib/format";
import { explainVerificationStatus } from "@/lib/plainLanguage";
import {
  HASH_CONFIRM_CHARS,
  diffRows,
  extraActionFields,
  formatCountdown,
  groupHash,
  hashConfirmed,
  secondsUntil,
} from "@/lib/planDiff";
import { useAuthStore } from "@/stores/authStore";

type Plan = Schemas["RemediationPlanResponse"];
type Approval = Schemas["ApprovalRecordResponse"];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Until the contract exposes the approval request id on the plan (GAP-015), the console uses an
 * `approval_id` field if the backend sends one, else the plan id (the convention the mock implements).
 */
function approvalIdFor(plan: Plan): string {
  const extra = (plan as Plan & { approval_id?: unknown }).approval_id;
  return typeof extra === "string" && UUID_RE.test(extra) ? extra : plan.id;
}

function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export function RemediationPage() {
  const tenant = useAuthStore((s) => s.tenant);
  return <RemediationView key={tenant} />;
}

function RemediationView() {
  const [params, setParams] = useSearchParams();
  const raw = params.get("plan");
  const planId = raw && UUID_RE.test(raw) ? raw : null;
  const plan = useRemediationPlan(planId);
  // Kept in component memory across role switches: approver decides, operator then executes.
  const [approval, setApproval] = useState<Approval | null>(null);

  return (
    <section className="space-y-6">
      <PageHeader
        title="Remediation & Approvals"
        description="Agents only propose. A human approver binds the exact plan_hash; an operator executes through the restricted gateway; an independent verifier checks the result. Denied, expired or mismatched plans never execute."
      />

      <CreatePlanCard onPlan={(id) => setParams({ plan: id })} />

      {!planId && !raw && (
        <>
          <RecentPlansCard activePlanId={planId} onSelect={(id) => setParams({ plan: id })} />
          <Card>
            <CardContent className="text-sm text-[#475569]">
              Open a plan from an <Link to="/agents" className="font-semibold text-[#0A66FF] hover:underline">agent run</Link>, select a saved plan above, or create one from open findings.
            </CardContent>
          </Card>
        </>
      )}

      {raw && !planId && (
        <p role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-900">
          The plan id in the address is not a valid UUID.
        </p>
      )}

      {planId && (
        <div className="flex justify-end">
          <Link to="/remediation" className="text-xs font-semibold text-[#0A66FF] hover:underline">
            View all saved plans
          </Link>
        </div>
      )}

      {planId && (
        <QueryState query={plan} resource="remediation plan">
          {(p) => (
            <>
              <PlanCard plan={p} />
              <DecisionCard plan={p} approval={approval} onDecided={setApproval} />
              <ExecutionCard plan={p} approval={approval} />
            </>
          )}
        </QueryState>
      )}
    </section>
  );
}

function RecentPlansCard({
  activePlanId,
  onSelect,
}: {
  activePlanId: string | null;
  onSelect: (planId: string) => void;
}) {
  const plans = useRemediationPlans();
  const items = plans.data?.items ?? [];
  if (plans.isLoading || plans.error || items.length === 0) return null;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Saved remediation plans ({plans.data?.total ?? items.length})</CardTitle>
          <CardDescription>
            Persisted plans, approvals, executions, and verifications for this tenant.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <Table aria-label="Saved remediation plans">
          <TableHeader>
            <TableRow>
              <TableHead>Plan</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Plan hash</TableHead>
              <TableHead>Expires</TableHead>
              <TableHead>Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.slice(0, 8).map((p) => (
              <TableRow key={p.id} aria-current={p.id === activePlanId ? "true" : undefined}>
                <TableCell className="font-mono text-xs">{p.id.slice(0, 8)}</TableCell>
                <TableCell>
                  <StatusBadge status={toVerificationStatus(p.status === "executed" ? "verified" : p.status)} label={humanize(p.status)} />
                </TableCell>
                <TableCell className="font-mono text-xs">{p.plan_hash.slice(0, 12)}…</TableCell>
                <TableCell className="text-xs text-[#64748B]">{formatDateTime(p.expires_at)}</TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant={p.id === activePlanId ? "default" : "secondary"}
                    onClick={() => onSelect(p.id)}
                  >
                    {p.id === activePlanId ? "Viewing" : "Open plan"}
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

// ---- Create a plan from findings (analyst) --------------------------------------------------

function CreatePlanCard({ onPlan }: { onPlan: (planId: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Propose a plan from findings</CardTitle>
          <CardDescription>Analyst role. The backend builds a typed plan (no free-form commands) and computes its canonical plan_hash.</CardDescription>
        </div>
        <Button variant="secondary" size="sm" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
          {open ? "Close" : "Choose findings"}
        </Button>
      </CardHeader>
      {open && <CreatePlanForm onPlan={onPlan} />}
    </Card>
  );
}

function CreatePlanForm({ onPlan }: { onPlan: (planId: string) => void }) {
  const findings = useFindings({ status: "open" });
  const create = useCreateRemediationPlan();
  const [selected, setSelected] = useState<string[]>([]);
  const [jobId, setJobId] = useState<string | null>(null);
  const job = useJob(jobId);
  const idempotencyKey = useRef(crypto.randomUUID());
  const handledJob = useRef<string | null>(null);

  useEffect(() => {
    const d = job.data;
    // Navigate once per finished planning job (onPlan is a new function on every render).
    if (d?.status && isTerminalJob(d.status) && d.resource_id && handledJob.current !== d.id) {
      handledJob.current = d.id;
      onPlan(d.resource_id);
    }
  }, [job.data, onPlan]);

  const items = findings.data?.items ?? [];
  const targets = [...new Set(items.filter((f) => selected.includes(f.id)).map((f) => f.asset_id).filter((x): x is string => Boolean(x)))];

  return (
    <CardContent className="space-y-3">
      <QueryState query={findings} resource="findings" isEmpty={(d) => d.items.length === 0} emptyMessage="No open findings to remediate.">
        {(d) => (
          <fieldset>
            <legend className="sr-only">Findings to remediate</legend>
            <ul className="max-h-64 space-y-1 overflow-auto">
              {d.items.map((f) => (
                <li key={f.id}>
                  <label className="flex items-center gap-3 rounded-lg px-2 py-1.5 text-sm hover:bg-[#F5F8FF]">
                    <input
                      type="checkbox"
                      className="accent-[#0A66FF]"
                      checked={selected.includes(f.id)}
                      onChange={(e) => setSelected(e.target.checked ? [...selected, f.id] : selected.filter((x) => x !== f.id))}
                    />
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-xs">{f.rule_id}</span>
                    <span className="text-xs text-[#64748B]">{f.id.slice(0, 8)}</span>
                  </label>
                </li>
              ))}
            </ul>
          </fieldset>
        )}
      </QueryState>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          disabled={selected.length === 0 || targets.length === 0 || create.isPending || (jobId !== null && !isTerminalJob(job.data?.status))}
          onClick={() =>
            create.mutate(
              { body: { finding_ids: selected, target_asset_ids: targets }, idempotencyKey: idempotencyKey.current },
              {
                onSuccess: (res) => {
                  idempotencyKey.current = crypto.randomUUID();
                  setJobId(res.job_id);
                },
              },
            )
          }
        >
          <FileCheck2 className="h-4 w-4" aria-hidden="true" />
          Propose plan
        </Button>
        {jobId && job.data && (
          <span role="status" className="text-xs text-[#475569]">
            Planning job: {humanize(job.data.status)} ({job.data.progress ?? 0}%)
          </span>
        )}
      </div>
      <ActionError error={create.error ?? job.error} action="Propose plan" />
    </CardContent>
  );
}

// ---- Plan inspection ------------------------------------------------------------------------

const PLAN_STATUS: Record<string, { label: string; tone: string }> = {
  awaiting_approval: { label: "Awaiting approval", tone: "border-[#0A66FF] bg-[#EEF4FF] text-[#0047B3]" },
  approved: { label: "Approved", tone: "border-emerald-200 bg-emerald-50 text-emerald-800" },
  denied: { label: "Denied — will not execute", tone: "border-rose-200 bg-rose-50 text-rose-800" },
  expired: { label: "Expired — will not execute", tone: "border-slate-300 bg-slate-100 text-slate-700" },
  cancelled: { label: "Cancelled", tone: "border-slate-300 bg-slate-100 text-slate-700" },
  executing: { label: "Executing", tone: "border-[#0A66FF] bg-[#EEF4FF] text-[#0047B3]" },
  executed: { label: "Executed", tone: "border-emerald-200 bg-emerald-50 text-emerald-800" },
};

function PlanStatusChip({ status }: { status: string }) {
  const s = PLAN_STATUS[status] ?? { label: humanize(status), tone: "border-slate-300 bg-slate-100 text-slate-700" };
  return <span className={`rounded-full border px-3 py-1 text-xs font-bold ${s.tone}`}>{s.label}</span>;
}

function PlanCard({ plan }: { plan: Plan }) {
  const now = useNow();
  const remaining = secondsUntil(plan.expires_at, now);
  const exactJson = useMemo(() => JSON.stringify(plan, null, 2), [plan]);

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>Plan {plan.id.slice(0, 8)}</CardTitle>
          <CardDescription>Policy version {plan.policy_version} · {plan.finding_ids?.length ?? 0} finding(s) · {plan.target_asset_ids?.length ?? 0} target asset(s)</CardDescription>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <PlanStatusChip status={plan.status} />
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-3 py-1 text-xs font-semibold ${
              remaining === 0 ? "border-rose-200 bg-rose-50 text-rose-800" : remaining < 300 ? "border-amber-200 bg-amber-50 text-amber-900" : "border-[#E2EBF8] bg-white text-[#334155]"
            }`}
          >
            <Clock className="h-3.5 w-3.5" aria-hidden="true" />
            {remaining === 0 ? "Expired" : `Expires in ${formatCountdown(remaining)}`}
          </span>
        </div>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="rounded-xl border-2 border-[#0A66FF] bg-[#F5F8FF] p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-[#0A66FF]">plan_hash (SHA-256 of the canonical plan)</div>
          <code className="mt-1 block break-all font-mono text-base font-semibold text-[#0B1A33]" aria-label="plan hash">
            {groupHash(plan.plan_hash)}
          </code>
          <p className="mt-1 text-xs text-[#475569]">An approval is valid only for this exact hash. Any change to the plan produces a different hash and voids the approval.</p>
        </div>

        {(plan.actions ?? []).map((action, i) => (
          <ActionBlock key={i} index={i} action={action} />
        ))}

        <div>
          <h3 className="text-sm font-semibold text-[#0B1A33]">Expected effects and residual risk</h3>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-[#334155]">
            {(plan.expected_effects ?? []).map((e, i) => (
              <li key={i} className={/residual/i.test(e) ? "font-medium text-amber-900" : undefined}>
                {e}
              </li>
            ))}
          </ul>
        </div>

        <details className="rounded-xl border border-[#E2EBF8]">
          <summary className="cursor-pointer px-4 py-2 text-sm font-semibold text-[#0B1A33]">Exact plan JSON as returned by the server</summary>
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words border-t border-[#E2EBF8] bg-[#F8FAFF] p-4 font-mono text-xs text-[#334155]">{exactJson}</pre>
        </details>
      </CardContent>
    </Card>
  );
}

export function ActionBlock({ action, index }: { action: Record<string, unknown>; index: number }) {
  const rows = diffRows(action.before, action.after);
  const preconditions = Array.isArray(action.preconditions) ? action.preconditions.map(String) : [];
  const args = action.arguments && typeof action.arguments === "object" ? (action.arguments as Record<string, unknown>) : {};
  const extra = extraActionFields(action);
  const details = { ...args, ...extra };
  return (
    <div className="rounded-xl border border-[#E2EBF8] p-4">
      <h3 className="flex flex-wrap items-center gap-2">
        <span className="rounded-full bg-[#0B1A33] px-2 py-0.5 text-[11px] font-bold text-white">Action {index + 1}</span>
        <span className="font-mono text-sm font-semibold">{String(action.action_type ?? action.action ?? "unspecified_action")}</span>
        {action.reversible === true ? (
          <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-800">Reversible</span>
        ) : action.reversible === false ? (
          <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-900">Not reversible</span>
        ) : (
          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-700">Reversibility not specified</span>
        )}
      </h3>

      {Object.keys(details).length > 0 && (
        <div className="mt-3">
          <h4 className="text-xs font-semibold uppercase text-[#64748B]">Typed arguments</h4>
          <div className="mt-1">
            <KeyValueList data={details} />
          </div>
        </div>
      )}

      {preconditions.length > 0 && (
        <div className="mt-3">
          <h4 className="text-xs font-semibold uppercase text-[#64748B]">Preconditions (revalidated at execution)</h4>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm">
            {preconditions.map((p, i) => (
              <li key={i}>{p}</li>
            ))}
          </ul>
        </div>
      )}

      {rows.length > 0 && (
        <div className="mt-3">
          <h4 className="text-xs font-semibold uppercase text-[#64748B]">Proposed change</h4>
          <Table aria-label={`Action ${index + 1} before and after`}>
            <TableHeader>
              <TableRow>
                <TableHead>Setting</TableHead>
                <TableHead>Before</TableHead>
                <TableHead>After</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.key}>
                  <TableCell className="font-medium">
                    {humanize(r.key)}
                    {r.changed && <span className="ml-2 rounded bg-[#EEF4FF] px-1.5 text-[10px] font-bold uppercase text-[#0047B3]">changed</span>}
                  </TableCell>
                  <TableCell className={`font-mono text-xs ${r.changed ? "bg-rose-50 text-rose-900 line-through decoration-rose-400" : ""}`}>
                    {r.changed && <span className="sr-only">removed: </span>}
                    {r.before}
                  </TableCell>
                  <TableCell className={`font-mono text-xs ${r.changed ? "bg-emerald-50 font-semibold text-emerald-900" : ""}`}>
                    {r.changed && <span className="sr-only">added: </span>}
                    {r.after}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {typeof action.rollback === "string" && (
        <p className="mt-3 text-xs text-[#475569]">
          <span className="font-semibold">Rollback step:</span> {action.rollback}
        </p>
      )}
    </div>
  );
}

// ---- Human decision (approver) --------------------------------------------------------------

function RoleChip({ role }: { role: string }) {
  const current = useAuthStore((s) => s.role);
  const ok = current === role;
  return (
    <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${ok ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-amber-200 bg-amber-50 text-amber-900"}`}>
      Requires {role}
      {ok ? " (you)" : ` · you are ${current}`}
    </span>
  );
}

function DecisionCard({ plan, approval, onDecided }: { plan: Plan; approval: Approval | null; onDecided: (a: Approval) => void }) {
  const decide = useDecideApproval();
  const now = useNow();
  const reasonId = useId();
  const confirmId = useId();
  const [reason, setReason] = useState("");
  const [typed, setTyped] = useState("");
  const idempotencyKey = useRef(crypto.randomUUID());

  const expired = secondsUntil(plan.expires_at, now) === 0;
  const open = plan.status === "awaiting_approval" && !expired;
  const confirmed = hashConfirmed(plan.plan_hash, typed);
  const reasonOk = reason.trim().length >= 3;
  const decided = approval && approval.plan_id === plan.id ? approval : null;

  const submit = (decision: "approved" | "denied") =>
    decide.mutate(
      { approvalId: approvalIdFor(plan), body: { decision, plan_hash: plan.plan_hash, reason: reason.trim() }, idempotencyKey: idempotencyKey.current },
      {
        onSuccess: (rec) => {
          idempotencyKey.current = crypto.randomUUID();
          onDecided(rec);
        },
      },
    );

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Human decision</CardTitle>
          <CardDescription>Binds decision, approver, reason and the exact plan_hash. Self-approval and expired plans are refused by the server.</CardDescription>
        </div>
        <RoleChip role="approver" />
      </CardHeader>
      <CardContent className="space-y-4">
        {decided && (
          <div
            role="status"
            className={`flex items-start gap-3 rounded-xl border p-3 text-sm ${
              decided.decision === "approved" ? "border-emerald-200 bg-emerald-50 text-emerald-950" : "border-rose-200 bg-rose-50 text-rose-950"
            }`}
          >
            {decided.decision === "approved" ? <CheckCircle2 className="mt-0.5 h-4 w-4 text-emerald-700" aria-hidden="true" /> : <ShieldX className="mt-0.5 h-4 w-4 text-rose-700" aria-hidden="true" />}
            <div>
              <div className="font-semibold">
                {decided.decision === "approved" ? "Approved" : "Denied"} by {decided.actor_id} at {formatDateTime(decided.created_at)}
              </div>
              <div className="mt-0.5">Reason: {decided.reason}</div>
              <div className="mt-0.5 font-mono text-xs">approval_id {decided.id} · plan_hash {decided.plan_hash.slice(0, 16)}…</div>
              {decided.decision === "denied" && <div className="mt-0.5 text-xs font-medium">Denied plans never execute. No side effects were produced.</div>}
            </div>
          </div>
        )}

        {!open && !decided && (
          <p className="text-sm text-[#475569]">
            {expired ? "This plan has expired. It must be regenerated and re-approved; it cannot be executed." : `No decision is pending (plan is ${humanize(plan.status).toLowerCase()}).`}
          </p>
        )}

        {open && (
          <>
            <div className="space-y-1.5">
              <label htmlFor={reasonId} className="text-xs font-semibold text-[#475569]">
                Reason (recorded in the audit log)
              </label>
              <textarea
                id={reasonId}
                rows={2}
                maxLength={500}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className="w-full rounded-xl border border-[#CBD8EC] px-3 py-2 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor={confirmId} className="text-xs font-semibold text-[#475569]">
                To approve, type the first {HASH_CONFIRM_CHARS} characters of the plan_hash you inspected
              </label>
              <input
                id={confirmId}
                value={typed}
                maxLength={64}
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => setTyped(e.target.value)}
                aria-invalid={typed.length > 0 && !confirmed}
                className="w-56 rounded-full border border-[#CBD8EC] px-3 py-1.5 font-mono text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
              />
              {typed.length >= HASH_CONFIRM_CHARS && !confirmed && <p className="text-xs text-rose-700">Does not match this plan's hash.</p>}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button disabled={!reasonOk || !confirmed || decide.isPending} onClick={() => submit("approved")}>
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Approve exact plan
              </Button>
              <Button variant="danger" disabled={!reasonOk || decide.isPending} onClick={() => submit("denied")}>
                <ShieldX className="h-4 w-4" aria-hidden="true" />
                Deny
              </Button>
            </div>
          </>
        )}
        <ActionError error={decide.error} action="Decision" />
      </CardContent>
    </Card>
  );
}

// ---- Execution, verification, rollback (operator) --------------------------------------------

function ExecutionCard({ plan, approval }: { plan: Plan; approval: Approval | null }) {
  const execute = useExecutePlan();
  const verify = useTriggerVerification();
  const approvalInputId = useId();
  const lookupInputId = useId();
  const persistedApproval =
    plan.status === "approved" || plan.status === "executed"
      ? ((plan as Plan & { approval_id?: string | null }).approval_id ?? "")
      : "";
  const sessionApproval =
    approval && approval.plan_id === plan.id && approval.decision === "approved"
      ? approval.id
      : persistedApproval;
  const [approvalId, setApprovalId] = useState(sessionApproval);
  const [execJobId, setExecJobId] = useState<string | null>(null);
  const [verifyJobId, setVerifyJobId] = useState<string | null>(null);
  const [manualVerificationId, setManualVerificationId] = useState("");
  const execJob = useJob(execJobId);
  const verifyJob = useJob(verifyJobId);
  const execKey = useRef(crypto.randomUUID());
  const verifyKey = useRef(crypto.randomUUID());

  useEffect(() => {
    if (sessionApproval) setApprovalId(sessionApproval);
  }, [sessionApproval]);

  const persistedActionId = (plan as Plan & { latest_action_id?: string | null }).latest_action_id ?? null;
  const persistedVerificationId =
    (plan as Plan & { latest_verification_id?: string | null }).latest_verification_id ?? null;

  const triggeredActionId = execJob.data && isTerminalJob(execJob.data.status) ? (execJob.data.resource_id ?? null) : null;
  const actionId = triggeredActionId ?? persistedActionId;
  const triggeredVerificationId = verifyJob.data && isTerminalJob(verifyJob.data.status) ? (verifyJob.data.resource_id ?? null) : null;
  const verificationId =
    triggeredVerificationId ??
    (UUID_RE.test(manualVerificationId.trim()) ? manualVerificationId.trim() : null) ??
    persistedVerificationId;
  const canTryExecute = UUID_RE.test(approvalId.trim()) && !execute.isPending && execJobId === null;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Execution &amp; independent verification</CardTitle>
          <CardDescription>Execution revalidates scope, policy, snapshot and approval, then runs once under an idempotency key. Verification is performed by a separate service role.</CardDescription>
        </div>
        <RoleChip role="operator" />
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor={approvalInputId} className="text-xs font-semibold text-[#475569]">
            Approval ID
          </label>
          <input
            id={approvalInputId}
            value={approvalId}
            onChange={(e) => setApprovalId(e.target.value)}
            placeholder="Filled automatically after approval in this session"
            className="w-full max-w-md rounded-full border border-[#CBD8EC] px-3 py-1.5 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            disabled={!canTryExecute}
            onClick={() =>
              execute.mutate(
                { planId: plan.id, body: { plan_hash: plan.plan_hash, approval_id: approvalId.trim() }, idempotencyKey: execKey.current },
                { onSuccess: (res) => setExecJobId(res.job_id) },
              )
            }
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            Execute approved plan
          </Button>
          <Button
            variant="secondary"
            disabled={!actionId || verify.isPending || verifyJobId !== null}
            onClick={() =>
              verify.mutate(
                { body: { action_id: actionId! }, idempotencyKey: verifyKey.current },
                { onSuccess: (res) => setVerifyJobId(res.job_id) },
              )
            }
          >
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            Run independent verification
          </Button>
          <Button variant="ghost" disabled title="No rollback endpoint in API contract v1 (GAP-015)">
            <Undo2 className="h-4 w-4" aria-hidden="true" />
            Roll back
          </Button>
        </div>
        <p className="text-xs text-[#64748B]">
          Rollback is not in API contract v1 (GAP-015). The plan's rollback step is re-activating the previous policy version; mail already sent cannot be recalled.
        </p>

        {execJobId && <JobLine label="Execution" job={execJob.data} error={execJob.error} />}
        {actionId && <p className="font-mono text-xs text-[#475569]">action_id {actionId}</p>}
        {verifyJobId && <JobLine label="Verification" job={verifyJob.data} error={verifyJob.error} />}

        <ActionError error={execute.error} action="Execution" />
        <ActionError error={verify.error} action="Verification" />

        <details className="rounded-xl border border-[#E2EBF8] px-3 py-2">
          <summary className="cursor-pointer text-xs font-semibold text-[#475569]">
            Inspect existing verification result by ID
          </summary>
          <div className="mt-2 space-y-1">
            <label htmlFor={lookupInputId} className="text-xs font-semibold text-[#475569]">
              Verification UUID
            </label>
            <input
              id={lookupInputId}
              value={manualVerificationId}
              onChange={(e) => setManualVerificationId(e.target.value)}
              placeholder="Paste verification UUID"
              className="w-full max-w-md rounded-full border border-[#CBD8EC] px-3 py-1.5 font-mono text-xs focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30"
            />
          </div>
        </details>

        {verificationId && <VerificationResult verificationId={verificationId} />}
      </CardContent>
    </Card>
  );
}

function JobLine({ label, job, error }: { label: string; job: Schemas["JobStatusResponse"] | undefined; error: unknown }) {
  if (error) return <ActionError error={error} action={`${label} status`} />;
  if (!job) return <p className="text-xs text-[#64748B]">{label}: queued…</p>;
  return (
    <div role="status" className="flex items-center gap-3 text-sm">
      <span className="font-semibold">{label}</span>
      <div className="h-2 w-48 overflow-hidden rounded-full bg-[#E2EBF8]" aria-hidden="true">
        <div className="h-full bg-[#0A66FF] transition-all" style={{ width: `${job.progress ?? 0}%` }} />
      </div>
      <span>
        {humanize(job.status)} ({job.progress ?? 0}%)
      </span>
      {job.error_code && <span className="font-mono text-xs text-rose-700">{job.error_code}</span>}
    </div>
  );
}

function VerificationResult({ verificationId }: { verificationId: string }) {
  const result = useVerification(verificationId);
  return (
    <QueryState query={result} resource="verification result" skeletonRows={2}>
      {(v) => {
        const rows = diffRows(v.before_state, v.after_state);
        const status = toVerificationStatus(v.verdict);
        const afterState = (v.after_state ?? {}) as {
          message_protection?: { status?: unknown; reason?: unknown };
          transport?: { status?: unknown; reason?: unknown };
        };
        const rawMsgStatus =
          typeof afterState.message_protection?.status === "string"
            ? afterState.message_protection.status
            : null;
        const msgStatus = rawMsgStatus
          ? toVerificationStatus(rawMsgStatus)
          : status === "verified" || status === "partial"
            ? "verified"
            : status;
        const msgReason =
          typeof afterState.message_protection?.reason === "string"
            ? afterState.message_protection.reason
            : null;
        const msgCardClass =
          msgStatus === "verified"
            ? "rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-950"
            : msgStatus === "failed"
              ? "rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-950"
              : "rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-900";
        return (
          <div className="space-y-3 rounded-xl border border-[#E2EBF8] p-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold">Verdict</span>
              <StatusBadge status={status} />
              <span className="text-xs text-[#64748B]">by {v.verifier_actor} · {formatDateTime(v.created_at)}</span>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <div className={msgCardClass}>
                <div className="font-semibold">Application / Message Layer</div>
                <p className="mt-1">
                  {msgStatus === "verified"
                    ? "Endpoint HYBRID_PQC_V1 metadata receipt verified: ML-KEM-768 + X25519 key establishment and ML-DSA-65 signing active on enrolled endpoints."
                    : explainVerificationStatus(msgStatus, msgReason).detail}
                </p>
              </div>
              <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-950">
                <div className="font-semibold">MTA Transport Layer (No Fake Green)</div>
                <p className="mt-1">
                  {status === "partial"
                    ? "Partial is the honest result for a message-level change: protected mail is verified, but the transport key exchange is still classical, so that finding stays open."
                    : `Transport verification verdict: ${humanize(v.verdict)}. Classical transport findings stay open until MTA TLS transport itself is upgraded.`}
                </p>
              </div>
            </div>
            <Table aria-label="Verification before and after">
              <TableHeader>
                <TableRow>
                  <TableHead>Observation</TableHead>
                  <TableHead>Before</TableHead>
                  <TableHead>After</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r) => (
                  <TableRow key={r.key}>
                    <TableCell className="font-medium">{humanize(r.key)}</TableCell>
                    <TableCell className="font-mono text-xs">{r.before}</TableCell>
                    <TableCell className={`font-mono text-xs ${r.changed ? "font-semibold text-emerald-900" : ""}`}>{r.after}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="text-xs text-[#475569]">
              Evidence: <span className="font-mono">{(v.evidence_ids ?? []).join(", ") || "none recorded"}</span>
            </div>
          </div>
        );
      }}
    </QueryState>
  );
}
