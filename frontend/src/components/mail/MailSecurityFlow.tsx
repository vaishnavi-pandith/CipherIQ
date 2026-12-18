import {
  AlertTriangle,
  ArrowRight,
  Lock,
  Mail,
  PauseCircle,
  Play,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  UserCheck,
} from "lucide-react";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { shortHash } from "@/lib/format";

export type MailFlowScenario = "idle" | "sending" | "protected" | "verified" | "held" | "tampered";

export interface MailFlowState {
  scenario: MailFlowScenario;
  source: "live" | "walkthrough";
  recipient?: string | null;
  envelopeSha256?: string | null;
  reason?: string | null;
  messageId?: string | null;
}

function WireConnector({
  active,
  blocked,
  danger,
  label,
}: {
  active: boolean;
  blocked?: boolean;
  danger?: boolean;
  label: string;
}) {
  const lineTone = danger
    ? "bg-rose-300"
    : blocked
      ? "bg-amber-300"
      : active
        ? "bg-[#0A66FF]"
        : "bg-[#CBD8EC]";
  return (
    <div className="flex flex-col items-center justify-center gap-1 py-1 lg:px-1" aria-hidden="true">
      <div className="relative flex h-6 w-full min-w-[3.5rem] items-center">
        <div className={`h-0.5 w-full rounded-full ${lineTone}`} />
        {active && !blocked && !danger && (
          <span className="animate-cipher-travel absolute top-1/2 h-2.5 w-2.5 -translate-y-1/2 rounded-full bg-[#0A66FF] ring-4 ring-[#0A66FF]/20" />
        )}
        {danger && (
          <span className="animate-cipher-reject absolute left-1/2 top-1/2 flex h-5 w-5 -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full bg-rose-600 text-white">
            <AlertTriangle className="h-3 w-3" />
          </span>
        )}
        {blocked && (
          <span className="absolute left-1/2 top-1/2 flex h-5 w-5 -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full bg-amber-500 text-white">
            <PauseCircle className="h-3 w-3" />
          </span>
        )}
        <ArrowRight className={`ml-auto h-3.5 w-3.5 shrink-0 ${danger ? "text-rose-600" : blocked ? "text-amber-600" : active ? "text-[#0A66FF]" : "text-[#94A3B8]"}`} />
      </div>
      <span className="text-[10px] font-semibold uppercase tracking-wide text-[#64748B]">{label}</span>
    </div>
  );
}

export function MailSecurityFlow({
  state,
  onSelectWalkthrough,
}: {
  state: MailFlowState;
  onSelectWalkthrough?: (scenario: MailFlowScenario) => void;
}) {
  const { scenario, source, recipient, envelopeSha256, reason } = state;

  const shieldActive = scenario === "sending" || scenario === "protected" || scenario === "verified" || scenario === "tampered";
  const heldAtShield = scenario === "held";
  const serverReached = scenario === "protected" || scenario === "verified" || scenario === "tampered";
  const bobVerified = scenario === "verified";
  const bobRejected = scenario === "tampered";

  const outcomeBanner = (() => {
    if (scenario === "held") {
      return {
        tone: "border-amber-200 bg-amber-50 text-amber-950",
        title: "Held before leaving Alice's device",
        body:
          reason ||
          `CipherIQ refused to send unprotected email to ${recipient ?? "the recipient"} because no active quantum-safe key was found (fail-closed: no silent downgrade).`,
      };
    }
    if (scenario === "tampered") {
      return {
        tone: "border-rose-200 bg-rose-50 text-rose-950",
        title: "Modified message rejected",
        body:
          reason ||
          "A modified envelope failed cryptographic integrity checks on Bob's device. Plaintext was never released.",
      };
    }
    if (scenario === "verified") {
      return {
        tone: "border-emerald-200 bg-emerald-50 text-emerald-950",
        title: "Observed in local endpoint demo: verified & decrypted locally",
        body: "Alice protected the message before transmission, the mail server stored only an encrypted envelope, and Bob verified and opened it locally. Independent 3-party verification stays separate on the Verify stage.",
      };
    }
    if (scenario === "protected" || scenario === "sending") {
      return {
        tone: "border-[#BFD6FF] bg-[#EEF4FF] text-[#0B1A33]",
        title: "Protection applied on Alice's device before transit",
        body: "Only an encrypted envelope leaves Alice's machine toward Postfix/Dovecot; Bob's local endpoint will verify and decrypt it on receipt.",
      };
    }
    return {
      tone: "border-[#E2EBF8] bg-[#F8FAFF] text-[#334155]",
      title: "Where security is added",
      body: "Send an email below—or pick a walkthrough scenario—to watch CipherIQ wrap plaintext locally before it ever touches the mail server.",
    };
  })();

  return (
    <Card className="overflow-hidden border-[#BFD6FF]">
      <CardHeader className="flex flex-wrap items-start justify-between gap-3 bg-[#F8FAFF]">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>How message protection works</CardTitle>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                source === "live"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-[#BFD6FF] bg-white text-[#0047B3]"
              }`}
            >
              {source === "live" ? "Live observed event" : "Interactive walkthrough"}
            </span>
          </div>
          <CardDescription>
            Readable email stays on Alice and Bob's devices; the mail server stores only an encrypted envelope.
          </CardDescription>
        </div>

        {onSelectWalkthrough && (
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Replay mail security animation">
            <Button size="sm" variant={scenario === "verified" ? "default" : "secondary"} onClick={() => onSelectWalkthrough("verified")}>
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Protected send
            </Button>
            <Button size="sm" variant={scenario === "held" ? "default" : "secondary"} onClick={() => onSelectWalkthrough("held")}>
              <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />
              Revoked hold
            </Button>
            <Button size="sm" variant={scenario === "tampered" ? "danger" : "secondary"} onClick={() => onSelectWalkthrough("tampered")}>
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              Tamper rejected
            </Button>
            {scenario !== "idle" && (
              <Button size="sm" variant="ghost" aria-label="Reset flow" onClick={() => onSelectWalkthrough("idle")}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
            )}
          </div>
        )}
      </CardHeader>

      <CardContent className="space-y-4 pt-5">
        <div className="grid grid-cols-1 items-stretch gap-2 lg:grid-cols-[1fr_auto_1.15fr_auto_1.1fr_auto_1fr]">
          {/* Stage 1: Alice */}
          <div
            className={`flex flex-col justify-between rounded-2xl border p-3.5 transition ${
              scenario !== "idle" ? "border-[#0A66FF]/40 bg-white shadow-sm" : "border-[#E2EBF8] bg-white"
            }`}
          >
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wide text-[#64748B]">
              <Mail className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
              <span>1. Alice's device</span>
            </div>
            <p className="mt-2 text-sm font-semibold text-[#0B1A33]">Writes readable email locally</p>
            <p className="mt-1 text-xs text-[#475569]">Plaintext stays inside Alice's browser and local endpoint.</p>
          </div>

          <WireConnector active={scenario !== "idle"} label="Local plaintext" />

          {/* Stage 2: CipherIQ Local Shield */}
          <div
            className={`relative flex flex-col justify-between rounded-2xl border p-3.5 transition ${
              heldAtShield
                ? "border-amber-400 bg-amber-50/70"
                : shieldActive
                  ? "animate-cipher-shield border-[#0A66FF] bg-[#EEF4FF]/80"
                  : "border-dashed border-[#9DBDF5] bg-[#F8FAFF]"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wide text-[#0047B3]">
                <Lock className="h-4 w-4 text-[#0A66FF]" aria-hidden="true" />
                2. Security added here
              </span>
              <span className="rounded-full bg-[#0A66FF] px-2 py-0.5 text-[10px] font-bold text-white">LOCAL</span>
            </div>
            <p className="mt-2 text-sm font-semibold text-[#0B1A33]">
              {heldAtShield ? "Blocked: recipient key missing or revoked" : "Encrypts & signs before leaving"}
            </p>
            <p className="mt-1 text-xs text-[#334155]">
              {heldAtShield
                ? "Held locally instead of falling back to weak or unencrypted delivery."
                : "Locks message with quantum-safe hybrid keys and Alice's signature."}
            </p>
          </div>

          <WireConnector
            active={serverReached}
            blocked={heldAtShield}
            label={heldAtShield ? "Blocked" : "Ciphertext"}
          />

          {/* Stage 3: Mail Server */}
          <div
            className={`flex flex-col justify-between rounded-2xl border p-3.5 transition ${
              serverReached ? "border-[#64748B]/50 bg-slate-50" : "border-[#E2EBF8] bg-white opacity-80"
            }`}
          >
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wide text-[#64748B]">
              <Server className="h-4 w-4 text-[#475569]" aria-hidden="true" />
              <span>3. Mail server</span>
            </div>
            <p className="mt-2 text-sm font-semibold text-[#0B1A33]">Stores encrypted envelope only</p>
            <div className="mt-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-[#334155]">
              <div>Plaintext: None (0 matches)</div>
              <div className="truncate text-[#64748B]">
                {envelopeSha256 ? `sha256: ${shortHash(envelopeSha256, 18)}` : "application/x-cipheriq-envelope"}
              </div>
            </div>
          </div>

          <WireConnector
            active={bobVerified}
            danger={bobRejected}
            blocked={heldAtShield}
            label={bobRejected ? "Modified" : heldAtShield ? "Not sent" : "IMAP fetch"}
          />

          {/* Stage 4: Bob's Device */}
          <div
            className={`flex flex-col justify-between rounded-2xl border p-3.5 transition ${
              bobRejected
                ? "animate-cipher-reject border-rose-400 bg-rose-50"
                : bobVerified
                  ? "border-emerald-400 bg-emerald-50/70"
                  : "border-[#E2EBF8] bg-white opacity-80"
            }`}
          >
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wide text-[#64748B]">
              {bobRejected ? (
                <ShieldX className="h-4 w-4 text-rose-600" aria-hidden="true" />
              ) : bobVerified ? (
                <ShieldCheck className="h-4 w-4 text-emerald-700" aria-hidden="true" />
              ) : (
                <UserCheck className="h-4 w-4 text-[#64748B]" aria-hidden="true" />
              )}
              <span>4. Bob's device</span>
            </div>
            <p className="mt-2 text-sm font-semibold text-[#0B1A33]">
              {bobRejected
                ? "Modified message rejected"
                : bobVerified
                  ? "Verified & opened locally"
                  : "Verifies & decrypts locally"}
            </p>
            <p className="mt-1 text-xs text-[#475569]">
              {bobRejected
                ? "Integrity check failed; plaintext was never released."
                : bobVerified
                  ? "Sender signature checked and decrypted with Bob's local private key."
                  : "Only Bob holds the private keys needed to open the envelope."}
            </p>
          </div>
        </div>

        <div role="status" className={`rounded-xl border p-3 text-xs ${outcomeBanner.tone}`}>
          <div className="font-semibold">{outcomeBanner.title}</div>
          <p className="mt-0.5">{outcomeBanner.body}</p>
        </div>

        <TechnicalDetails summary="Technical details · Cryptographic profile & local boundaries">
          <div className="grid gap-1.5 sm:grid-cols-2">
            <div>
              <span className="font-semibold text-[#0B1A33]">Profile:</span>{" "}
              <span className="font-mono">HYBRID_PQC_V1</span>
            </div>
            <div>
              <span className="font-semibold text-[#0B1A33]">Key exchange &amp; cipher:</span>{" "}
              <span className="font-mono">ML-KEM-768 + X25519 → HKDF-SHA256 → AES-256-GCM</span>
            </div>
            <div>
              <span className="font-semibold text-[#0B1A33]">Authenticity signature:</span>{" "}
              <span className="font-mono">ML-DSA-65</span> over canonical JSON/CBOR MIME
            </div>
            <div>
              <span className="font-semibold text-[#0B1A33]">Loopback endpoints:</span>{" "}
              <span className="font-mono">Alice 127.0.0.1:8101 · Bob 127.0.0.1:8102</span>
            </div>
          </div>
        </TechnicalDetails>
      </CardContent>
    </Card>
  );
}
