import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Clock,
  FileSearch,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  useAssets,
  useCaptures,
  useFindings,
  usePolicies,
  useQuantumReadiness,
  useRiskPosture,
  useVerifications,
} from "@/api/hooks";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge, toVerificationStatus } from "@/components/StatusBadge";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { MailSecurityFlow, type MailFlowScenario } from "@/components/mail/MailSecurityFlow";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatPercent, shortHash } from "@/lib/format";
import { explainRule, explainVerificationStatus } from "@/lib/plainLanguage";

const STAGES = [
  { id: "observe", label: "Observe", short: "1. Observe", Icon: FileSearch },
  { id: "explain", label: "Explain the risk", short: "2. Explain", Icon: Clock },
  { id: "investigate", label: "Investigate", short: "3. Investigate", Icon: Network },
  { id: "protect", label: "Protect", short: "4. Protect", Icon: Lock },
  { id: "verify", label: "Verify", short: "5. Verify", Icon: ShieldCheck },
] as const;

type StageId = (typeof STAGES)[number]["id"];

export function GuidedDemoPage() {
  const [stageIdx, setStageIdx] = useState(0);
  const [mailWalkthrough, setMailWalkthrough] = useState<MailFlowScenario>("verified");

  const assets = useAssets();
  const captures = useCaptures();
  const findings = useFindings({ status: "open" });
  const posture = useRiskPosture();
  const readiness = useQuantumReadiness();
  const policies = usePolicies();
  const verifications = useVerifications();
  const latestVerification = (verifications.data?.items ?? [])[0] ?? null;
  const latestVerdict = latestVerification?.verdict ?? "unknown";
  const msgSummary = explainVerificationStatus(
    latestVerdict,
    latestVerification
      ? undefined
      : "Sending a demo email proves the local workflow, while formal independent verification stays 'Not enough evidence yet' until an independent observer submits signed receipts on Remediation.",
  );

  const stage = STAGES[stageIdx];
  const assetList = assets.data?.items ?? [];
  const captureList = captures.data?.items ?? [];
  const findingList = findings.data?.items ?? [];
  const policyList = policies.data?.items ?? [];

  const primaryFinding =
    findingList.find((f) => f.rule_id === "KEX_CLASSICAL") ??
    findingList.find((f) => f.rule_id === "MAIL_PLAINTEXT") ??
    findingList[0] ??
    null;

  const primaryExplanation = primaryFinding ? explainRule(primaryFinding.rule_id) : explainRule("KEX_CLASSICAL");
  const affectedAsset =
    assetList.find((a) => a.id === primaryFinding?.asset_id) ?? assetList[0] ?? null;

  const hasTransportExposure = findingList.some((f) =>
    ["KEX_CLASSICAL", "TLS_DEPRECATED", "TLS_WEAK_CIPHER", "MAIL_PLAINTEXT", "UPGRADE_MISSING", "KEX_NO_FS"].includes(
      f.rule_id,
    ),
  );
  const activePqcPolicy = policyList.find(
    (p) =>
      p.status === "active" &&
      (p.conditions as Record<string, unknown> | undefined)?.required_profile === "HYBRID_PQC_V1",
  );
  const horizonYears = readiness.data?.confidentiality_horizon_years ?? affectedAsset?.confidentiality_years ?? null;

  const go = (id: StageId) => {
    const idx = STAGES.findIndex((s) => s.id === id);
    if (idx >= 0) setStageIdx(idx);
  };

  return (
    <section className="space-y-6">
      <PageHeader
        title="Guided Story"
        description="Can someone collect an email today and read it when quantum computers become powerful enough?"
        actions={
          <Link
            to="/overview"
            className="inline-flex items-center gap-1.5 rounded-full border border-[#CBD8EC] bg-white px-3.5 py-1.5 text-xs font-semibold text-[#0B1A33] hover:bg-[#EEF4FF]"
          >
            Back to overview
          </Link>
        }
      />

      {/* Persistent 5-stage progress bar */}
      <nav aria-label="Guided demo stages" className="rounded-2xl border border-[#E2EBF8] bg-white p-3 shadow-sm">
        <ol className="grid grid-cols-1 gap-2 sm:grid-cols-5">
          {STAGES.map((s, idx) => {
            const Icon = s.Icon;
            const current = idx === stageIdx;
            const done = idx < stageIdx;
            return (
              <li key={s.id}>
                <button
                  type="button"
                  onClick={() => go(s.id)}
                  aria-current={current ? "step" : undefined}
                  className={`flex w-full items-center gap-2 rounded-xl border px-3 py-2 text-left text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF] ${
                    current
                      ? "border-[#0A66FF] bg-[#0A66FF] text-white shadow-sm"
                      : done
                        ? "border-emerald-200 bg-emerald-50 text-emerald-900 hover:bg-emerald-100/70"
                        : "border-[#E2EBF8] bg-[#F8FAFF] text-[#334155] hover:bg-[#EEF4FF]"
                  }`}
                >
                  {done ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  ) : (
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate">{s.short}</span>
                </button>
              </li>
            );
          })}
        </ol>
      </nav>

      {/* Stage 1: Observe */}
      {stage.id === "observe" && (
        <Card>
          <CardHeader>
            <div>
              <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#0A66FF]">
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                Stage 1 · Observe real traffic
              </div>
              <CardTitle className="mt-1 text-xl">
                {captureList.length > 0
                  ? "This email connection uses cryptography we can inspect directly from captured packets."
                  : "Upload a captured mail session to inspect how it protects data on the wire."}
              </CardTitle>
              <CardDescription>
                CipherIQ analyzes recorded email network traffic instead of guessing from configuration claims.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-[#64748B]">Observed captures</div>
                <div className="mt-1 text-3xl font-bold text-[#0B1A33]">{captureList.length}</div>
                <p className="mt-1 text-xs text-[#475569]">
                  {captureList[0]
                    ? `Latest file verified by hash (${shortHash(captureList[0].sha256, 16)}).`
                    : "No captures uploaded for this tenant yet."}
                </p>
              </div>
              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-[#64748B]">Key takeaway</div>
                <p className="mt-1 text-sm font-semibold text-[#0B1A33]">
                  {primaryFinding
                    ? primaryExplanation.headline
                    : "This email connection uses classical key exchange."}
                </p>
                <p className="mt-1 text-xs text-[#475569]">
                  {primaryFinding
                    ? primaryExplanation.summary
                    : "Upload a capture on Forensics to inspect exact TLS/SMTP handshakes."}
                </p>
              </div>
            </div>

            <TechnicalDetails>
              <div className="space-y-1">
                <div>
                  <strong className="text-[#0B1A33]">Primary rule:</strong>{" "}
                  <span className="font-mono">{primaryFinding?.rule_id ?? "KEX_CLASSICAL"}</span>
                </div>
                <div>
                  <strong className="text-[#0B1A33]">Mail server in scope:</strong>{" "}
                  <span className="font-mono">{affectedAsset?.hostname ?? "awaiting capture"}</span>
                </div>
              </div>
            </TechnicalDetails>

            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/forensics"
                className="inline-flex items-center gap-1.5 rounded-full bg-[#0A66FF] px-4 py-2 text-sm font-semibold text-white hover:bg-[#0855D6]"
              >
                Open Forensics &amp; upload capture
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
              <span className="text-xs text-[#64748B]">Next: understand why classical encryption today creates future risk.</span>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Stage 2: Explain the risk */}
      {stage.id === "explain" && (
        <Card>
          <CardHeader>
            <div>
              <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#0A66FF]">
                <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                Stage 2 · Explain the risk
              </div>
              <CardTitle className="mt-1 text-xl">
                Sensitive data can remain at risk long after it is sent.
              </CardTitle>
              <CardDescription>
                Even when an email looks encrypted today, long-lived secrets can be recorded and decrypted later.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="rounded-xl border border-orange-200 bg-orange-50/70 p-4">
              <div className="text-sm font-bold text-[#0B1A33]">{primaryExplanation.headline}</div>
              <p className="mt-1 text-sm text-[#334155]">{primaryExplanation.summary}</p>
              <p className="mt-2 font-mono text-xs text-[#64748B]">
                Technical detail: {primaryExplanation.technicalLabel}
              </p>
            </div>

            <div className="grid gap-3 md:grid-cols-3" aria-label="Future quantum decryption timeline">
              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-[#0A66FF]">1. Collect today</div>
                <p className="mt-1 text-sm font-semibold text-[#0B1A33]">Encrypted mail crosses networks</p>
                <p className="mt-1 text-xs text-[#475569]">
                  An eavesdropper records the encrypted traffic session without needing to break it immediately.
                </p>
              </div>
              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-[#0A66FF]">2. Store</div>
                <p className="mt-1 text-sm font-semibold text-[#0B1A33]">
                  {horizonYears ? `Data must stay secret ${horizonYears}+ years` : "Confidentiality outlives transport"}
                </p>
                <p className="mt-1 text-xs text-[#475569]">
                  Contracts, legal mail, and identities remain valuable years after delivery.
                </p>
              </div>
              <div className="rounded-xl border border-rose-200 bg-rose-50/60 p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-rose-700">3. Potentially decrypt later</div>
                <p className="mt-1 text-sm font-semibold text-[#0B1A33]">Classical keys break first</p>
                <p className="mt-1 text-xs text-[#475569]">
                  Sufficiently capable quantum computers can solve classical key exchange used on stored sessions.
                </p>
              </div>
            </div>

            <TechnicalDetails>
              <div className="flex flex-wrap gap-4">
                <span>
                  <strong className="text-[#0B1A33]">Exposure status:</strong>{" "}
                  {readiness.data?.hndl_exposure_status ?? "not enough evidence yet"}
                </span>
                <span>
                  <strong className="text-[#0B1A33]">Posture coverage:</strong>{" "}
                  {posture.data ? formatPercent(posture.data.coverage_ratio) : "not enough evidence yet"}
                </span>
              </div>
            </TechnicalDetails>

            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/quantum"
                className="inline-flex items-center gap-1.5 rounded-full bg-[#0A66FF] px-4 py-2 text-sm font-semibold text-white hover:bg-[#0855D6]"
              >
                Open Quantum Posture &amp; roadmap
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Stage 3: Investigate */}
      {stage.id === "investigate" && (
        <Card>
          <CardHeader>
            <div>
              <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#0A66FF]">
                <Network className="h-3.5 w-3.5" aria-hidden="true" />
                Stage 3 · Investigate &amp; connect evidence
              </div>
              <CardTitle className="mt-1 text-xl">
                CipherIQ connects the packet evidence to the affected mail server and a proposed fix.
              </CardTitle>
              <CardDescription>
                Instead of overwhelming operators with raw logs or six agent names first, CipherIQ summarizes what was found and proposed.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wide text-[#64748B]">
                  <ShieldAlert className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                  <span>Affected asset &amp; finding</span>
                </div>
                <p className="mt-2 text-sm font-semibold text-[#0B1A33]">
                  {affectedAsset ? affectedAsset.hostname : "No mail asset observed yet"}
                </p>
                <p className="mt-1 text-xs text-[#475569]">
                  {primaryFinding
                    ? `${primaryExplanation.headline}: ${primaryExplanation.summary}`
                    : "Upload a capture to link findings to an asset."}
                </p>
              </div>

              <div className="rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-4">
                <div className="text-xs font-bold uppercase tracking-wide text-[#64748B]">How the investigation runs</div>
                <ul className="mt-2 space-y-1 text-xs text-[#334155]">
                  <li><strong>Found:</strong> Classical key exchange in captured traffic.</li>
                  <li><strong>Connected:</strong> Linked finding to affected server and NIST/RFC guidance.</li>
                  <li><strong>Proposed:</strong> Typed protection plan (never executed automatically).</li>
                  <li><strong>Waiting for a person:</strong> Human approval required next.</li>
                </ul>
              </div>
            </div>

            <TechnicalDetails>
              <div>
                <strong className="text-[#0B1A33]">Graph path pattern:</strong>{" "}
                <span className="font-mono">Asset -[:HANDLES]-&gt; NetworkSession -[:NEGOTIATES]-&gt; CryptoAlgorithm -[:AFFECTED_BY]-&gt; Vulnerability</span>
              </div>
            </TechnicalDetails>

            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/agents"
                className="inline-flex items-center gap-1.5 rounded-full bg-[#0A66FF] px-4 py-2 text-sm font-semibold text-white hover:bg-[#0855D6]"
              >
                Open Agent investigation
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
              <Link
                to="/graph"
                className="inline-flex items-center gap-1.5 rounded-full border border-[#CBD8EC] bg-white px-4 py-2 text-sm font-semibold text-[#0B1A33] hover:bg-[#EEF4FF]"
              >
                Explore dependency graph
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Stage 4: Protect */}
      {stage.id === "protect" && (
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <div>
                <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#0A66FF]">
                  <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                  Stage 4 · Protect with human approval
                </div>
                <CardTitle className="mt-1 text-xl">
                  A person approves the action before protection is applied—and mail is wrapped on each device.
                </CardTitle>
                <CardDescription>
                  Policies require human sign-off on an exact hash. Once active, Alice encrypts locally, the server stores ciphertext only, and Bob opens locally.
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3 text-xs">
                <div>
                  <span className="font-semibold text-[#0B1A33]">Active outbound policy: </span>
                  <span className="text-[#334155]">
                    {activePqcPolicy
                      ? `${activePqcPolicy.name} (version ${activePqcPolicy.version})`
                      : "Approve and execute a plan on Remediation to activate quantum-safe policy"}
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Link
                    to="/remediation"
                    className="inline-flex items-center gap-1 rounded-full border border-[#CBD8EC] bg-white px-3 py-1 font-semibold text-[#0B1A33] hover:bg-[#EEF4FF]"
                  >
                    Open Remediation approvals
                  </Link>
                  <Link
                    to="/mail"
                    className="inline-flex items-center gap-1 rounded-full bg-[#0A66FF] px-3 py-1 font-semibold text-white hover:bg-[#0855D6]"
                  >
                    Try live Secure Mail
                  </Link>
                </div>
              </div>
            </CardContent>
          </Card>

          <MailSecurityFlow
            state={{
              scenario: mailWalkthrough,
              source: "walkthrough",
              recipient: mailWalkthrough === "held" ? "carol@lab.cipheriq.test" : "bob@cipheriq.test",
            }}
            onSelectWalkthrough={setMailWalkthrough}
          />
        </div>
      )}

      {/* Stage 5: Verify */}
      {stage.id === "verify" && (
        <Card>
          <CardHeader>
            <div>
              <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#0A66FF]">
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                Stage 5 · Honest verification result
              </div>
              <CardTitle className="mt-1 text-xl">
                We show what improved and what still needs work.
              </CardTitle>
              <CardDescription>
                Protecting the message payload stops mail-server snooping, while upgrading the mail server&apos;s own transport connection is verified separately.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="divide-y divide-[#E2EBF8] rounded-2xl border border-[#E2EBF8] bg-white">
              <div className="flex flex-wrap items-start justify-between gap-4 p-4">
                <div className="space-y-1">
                  <div className="text-sm font-bold text-[#0B1A33]">1. Message protection</div>
                  <p className="text-xs text-[#475569]">{msgSummary.detail}</p>
                </div>
                <StatusBadge
                  status={toVerificationStatus(latestVerdict)}
                  label={msgSummary.label}
                />
              </div>

              <div className="flex flex-wrap items-start justify-between gap-4 p-4">
                <div className="space-y-1">
                  <div className="text-sm font-bold text-[#0B1A33]">2. Mail transport (MTA connection)</div>
                  <p className="text-xs text-[#475569]">
                    {hasTransportExposure
                      ? "Classical key exchange or transport findings remain open on the mail server until the server transport layer itself is upgraded."
                      : "No open classical transport findings currently observed for this tenant."}
                  </p>
                </div>
                <StatusBadge
                  status={hasTransportExposure ? "failed" : toVerificationStatus(posture.data?.overall_status)}
                  label={hasTransportExposure ? "Open transport finding" : explainVerificationStatus(posture.data?.overall_status ?? "unknown").label}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/remediation"
                className="inline-flex items-center gap-1.5 rounded-full bg-[#0A66FF] px-4 py-2 text-sm font-semibold text-white hover:bg-[#0855D6]"
              >
                Run independent verification
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
              <Link
                to="/reports"
                className="inline-flex items-center gap-1.5 rounded-full border border-[#CBD8EC] bg-white px-4 py-2 text-sm font-semibold text-[#0B1A33] hover:bg-[#EEF4FF]"
              >
                Export forensic report
              </Link>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Stage Next/Previous footer */}
      <div className="flex items-center justify-between pt-2">
        <Button
          variant="secondary"
          disabled={stageIdx === 0}
          onClick={() => setStageIdx((i) => Math.max(0, i - 1))}
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Previous step
        </Button>
        <span className="text-xs font-medium text-[#64748B]">
          Step {stageIdx + 1} of {STAGES.length}
        </span>
        <Button
          disabled={stageIdx === STAGES.length - 1}
          onClick={() => setStageIdx((i) => Math.min(STAGES.length - 1, i + 1))}
        >
          Next step
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </section>
  );
}
