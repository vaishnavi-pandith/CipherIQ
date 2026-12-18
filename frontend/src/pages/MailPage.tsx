import {
  Clock,
  Download,
  FlaskConical,
  Lock,
  MailWarning,
  PauseCircle,
  Paperclip,
  RefreshCw,
  Send,
  ShieldCheck,
  ShieldX,
  Unplug,
  X,
} from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { MailSecurityFlow, type MailFlowScenario, type MailFlowState } from "@/components/mail/MailSecurityFlow";
import { PageHeader } from "@/components/PageHeader";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { resolveBridge } from "@/lib/bridgeRegistry";
import { formatBytes, formatDateTime, shortHash } from "@/lib/format";
import {
  BridgeError,
  MAX_ATTACHMENT_BYTES,
  fileToBase64,
  isEmail,
  parseAddresses,
  saveBlob,
  type BridgeClient,
} from "@/lib/mailBridge";
import type {
  BridgePersona,
  BridgeStatus,
  InboxItem,
  InjectKind,
  MessageView,
  RecipientCapability,
  RelayEvidence,
  SendResult,
} from "@/types/bridge";

const INBOX_POLL_MS = 2500;

// ---- State badges (icon + text, never colour alone) -----------------------------------------

const MAIL_STATE: Record<string, { label: string; tone: string; Icon: typeof ShieldCheck }> = {
  verified: { label: "PQC verified", tone: "border-emerald-200 bg-emerald-50 text-emerald-800", Icon: ShieldCheck },
  submitted: { label: "Protected & submitted", tone: "border-[#BFD6FF] bg-[#EEF4FF] text-[#0047B3]", Icon: Send },
  protected: { label: "Protected", tone: "border-[#BFD6FF] bg-[#EEF4FF] text-[#0047B3]", Icon: Lock },
  queued: { label: "Queued", tone: "border-slate-300 bg-slate-100 text-slate-700", Icon: Clock },
  held: { label: "Held — not sent", tone: "border-amber-200 bg-amber-50 text-amber-900", Icon: PauseCircle },
  failed: { label: "Rejected", tone: "border-rose-200 bg-rose-50 text-rose-800", Icon: ShieldX },
  quarantined: { label: "Quarantined", tone: "border-rose-200 bg-rose-50 text-rose-800", Icon: ShieldX },
  legacy: { label: "Legacy (unprotected)", tone: "border-slate-300 bg-slate-100 text-slate-700", Icon: MailWarning },
};

export function MailStateBadge({ state }: { state: string }) {
  const s = MAIL_STATE[state] ?? { label: state, tone: "border-slate-300 bg-slate-100 text-slate-700", Icon: MailWarning };
  const Icon = s.Icon;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${s.tone}`}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {s.label}
    </span>
  );
}

const CAPABILITY: Record<string, { label: string; tone: string }> = {
  capable: { label: "HYBRID_PQC_V1 key active", tone: "bg-emerald-50 text-emerald-800 border-emerald-200" },
  revoked: { label: "Key revoked — will be held", tone: "bg-amber-50 text-amber-900 border-amber-200" },
  unknown: { label: "No PQC key — will be held", tone: "bg-amber-50 text-amber-900 border-amber-200" },
  incompatible: { label: "Incompatible — will be held", tone: "bg-amber-50 text-amber-900 border-amber-200" },
};

function BridgeErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const e = error instanceof BridgeError ? error : null;
  return (
    <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-900">
      <span className="font-semibold">{e ? e.code : "Error"}:</span> {error instanceof Error ? error.message : String(error)}
    </div>
  );
}

// ---- Bridge connection ----------------------------------------------------------------------

function useBridgeStatus(client: BridgeClient | null) {
  const [status, setStatus] = useState<BridgeStatus | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [checking, setChecking] = useState(false);
  const check = useCallback(async () => {
    if (!client) return;
    setChecking(true);
    try {
      setStatus(await client.status());
      setError(null);
    } catch (err) {
      setStatus(null);
      setError(err);
    } finally {
      setChecking(false);
    }
  }, [client]);
  useEffect(() => {
    void check();
  }, [check]);
  return { status, error, checking, check };
}

function EndpointHeader({
  persona,
  client,
  bridge,
}: {
  persona: BridgePersona;
  client: BridgeClient;
  bridge: ReturnType<typeof useBridgeStatus>;
}) {
  const name = persona === "alice" ? "Alice" : "Bob";
  return (
    <CardHeader>
      <div className="min-w-0">
        <CardTitle>
          {name}'s endpoint{persona === "alice" ? " · sender" : " · recipient"}
        </CardTitle>
        <CardDescription>
          {persona === "alice"
            ? "Encrypts and signs messages locally before they leave this device."
            : "Checks the sender signature and decrypts mail locally on receipt."}
        </CardDescription>
        <TechnicalDetails summary="Technical details · Endpoint & key identity" className="mt-2">
          <div className="font-mono text-[11px] text-[#334155]">
            {client.baseUrl}
            {client.synthetic ? " · synthetic" : ""}
          </div>
          {bridge.status && (
            <div className="text-[11px] text-[#475569]">
              {bridge.status.identity} · {bridge.status.profile} · key epoch {bridge.status.key_epoch} ·{" "}
              <span className="font-mono">{shortHash(bridge.status.key_fingerprint, 20)}</span>
            </div>
          )}
        </TechnicalDetails>
      </div>
      {bridge.status ? (
        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-800">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          Connected
        </span>
      ) : (
        <Button size="sm" variant="secondary" onClick={() => void bridge.check()} disabled={bridge.checking}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Retry
        </Button>
      )}
    </CardHeader>
  );
}

function Unreachable({ persona, error }: { persona: BridgePersona; error: unknown }) {
  const port = persona === "alice" ? 8101 : 8102;
  return (
    <div role="alert" className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 p-3 text-sm text-amber-950">
      <Unplug className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
      <div>
        <div className="font-semibold">Local endpoint not reachable</div>
        <p className="mt-0.5">{error instanceof Error ? error.message : String(error)}</p>
        <p className="mt-0.5 text-xs">
          Start the {persona} endpoint bridge on 127.0.0.1:{port} (endpoint/, Dev 1). Mail is never routed through the central API as a fallback.
        </p>
      </div>
    </div>
  );
}

// ---- Alice: compose & outbox -----------------------------------------------------------------

function CapabilityChips({ caps }: { caps: RecipientCapability[] }) {
  if (caps.length === 0) return null;
  return (
    <ul aria-label="Recipient key status" className="flex flex-wrap gap-1.5">
      {caps.map((c) => {
        const s = CAPABILITY[c.status] ?? CAPABILITY.unknown;
        return (
          <li key={c.email} className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${s.tone}`} title={c.reason ?? undefined}>
            {c.email}: {s.label}
          </li>
        );
      })}
    </ul>
  );
}

function SendResultView({ result }: { result: SendResult }) {
  return (
    <div role="status" className="space-y-2 rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <MailStateBadge state={result.state} />
        <span className="font-mono text-xs text-[#475569]">message {result.message_id.slice(0, 8)}</span>
        {result.profile && <span className="text-xs text-[#475569]">{result.profile}</span>}
      </div>
      {result.reason && (
        <p className={result.state === "held" ? "font-medium text-amber-900" : "text-[#334155]"}>
          {result.reason_code && <span className="font-mono text-xs">{result.reason_code}: </span>}
          {result.reason}
        </p>
      )}
      {result.state === "held" && <p className="text-xs font-semibold text-amber-900">No silent downgrade: held recipients received nothing, not even a legacy copy.</p>}
      <ul className="space-y-0.5 text-xs">
        {result.recipients.map((r) => (
          <li key={r.email} className="flex items-center gap-2">
            <MailStateBadge state={r.state} />
            <span>{r.email}</span>
            {r.reason_code && <span className="font-mono text-[#64748B]">{r.reason_code}</span>}
          </li>
        ))}
      </ul>
      {result.envelope_sha256 && (
        <p className="font-mono text-[11px] text-[#475569]">application/x-cipheriq-envelope sha256 {shortHash(result.envelope_sha256, 24)}</p>
      )}
    </div>
  );
}

function ComposePanel({ client, onSent }: { client: BridgeClient; onSent: (result: SendResult) => void }) {
  const toId = useId();
  const bccId = useId();
  const subjectId = useId();
  const bodyId = useId();
  const fileId = useId();
  const classId = useId();
  const [to, setTo] = useState("bob@lab.cipheriq.test");
  const [bcc, setBcc] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [classification, setClassification] = useState<"confidential" | "internal">("confidential");
  const [files, setFiles] = useState<File[]>([]);
  const [caps, setCaps] = useState<RecipientCapability[]>([]);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<SendResult | null>(null);
  const idempotencyKey = useRef(crypto.randomUUID());
  const fileInput = useRef<HTMLInputElement>(null);

  const toList = parseAddresses(to);
  const bccList = parseAddresses(bcc);
  const allRecipients = [...new Set([...toList, ...bccList])];
  const invalid = allRecipients.filter((e) => !isEmail(e));
  const totalBytes = files.reduce((n, f) => n + f.size, 0);
  const tooLarge = totalBytes > MAX_ATTACHMENT_BYTES;

  const preflight = useCallback(async () => {
    const list = [...new Set([...parseAddresses(to), ...parseAddresses(bcc)])].filter(isEmail);
    try {
      setCaps(await Promise.all(list.map((e) => client.capability(e))));
    } catch (err) {
      setError(err);
    }
  }, [client, to, bcc]);

  useEffect(() => {
    void preflight();
    // Only on mount for the default recipient; later checks run on blur.
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const send = async () => {
    setSending(true);
    setError(null);
    setResult(null);
    try {
      const attachments = await Promise.all(
        files.map(async (f) => ({ filename: f.name, content_type: f.type || "application/octet-stream", content_base64: await fileToBase64(f) })),
      );
      const res = await client.send(
        { to: toList, bcc: bccList.length ? bccList : undefined, subject, body_text: body, classification, attachments },
        idempotencyKey.current,
      );
      setResult(res);
      idempotencyKey.current = crypto.randomUUID();
      // Do not keep plaintext around after it has been handed to the endpoint.
      setSubject("");
      setBody("");
      setFiles([]);
      if (fileInput.current) fileInput.current.value = "";
      onSent(res);
    } catch (err) {
      setError(err);
    } finally {
      setSending(false);
    }
  };

  const inputClass = "w-full rounded-xl border border-[#CBD8EC] px-3 py-2 text-sm focus:border-[#0A66FF] focus:outline-none focus:ring-2 focus:ring-[#0A66FF]/30";

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <label htmlFor={toId} className="text-xs font-semibold text-[#475569]">
            To
          </label>
          <input id={toId} value={to} onChange={(e) => setTo(e.target.value)} onBlur={() => void preflight()} className={inputClass} autoComplete="off" />
        </div>
        <div className="space-y-1">
          <label htmlFor={bccId} className="text-xs font-semibold text-[#475569]">
            Bcc (separate protected copy each)
          </label>
          <input id={bccId} value={bcc} onChange={(e) => setBcc(e.target.value)} onBlur={() => void preflight()} className={inputClass} autoComplete="off" />
        </div>
      </div>
      <CapabilityChips caps={caps.filter((c) => allRecipients.includes(c.email))} />
      {invalid.length > 0 && <p className="text-xs text-rose-700">Not an email address: {invalid.join(", ")}</p>}

      <div className="space-y-1">
        <label htmlFor={subjectId} className="text-xs font-semibold text-[#475569]">
          Subject (protected inside the envelope)
        </label>
        <input id={subjectId} value={subject} onChange={(e) => setSubject(e.target.value)} className={inputClass} autoComplete="off" />
      </div>
      <div className="space-y-1">
        <label htmlFor={bodyId} className="text-xs font-semibold text-[#475569]">
          Message (plain text)
        </label>
        <textarea id={bodyId} rows={5} value={body} onChange={(e) => setBody(e.target.value)} className={inputClass} />
      </div>
      <div className="flex flex-wrap items-end gap-4">
        <div className="space-y-1">
          <label htmlFor={fileId} className="text-xs font-semibold text-[#475569]">
            Attachments (10 MiB total)
          </label>
          <input
            id={fileId}
            ref={fileInput}
            type="file"
            multiple
            onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
            className="block text-xs file:mr-2 file:rounded-full file:border file:border-[#CBD8EC] file:bg-white file:px-3 file:py-1 file:text-xs file:font-semibold"
          />
        </div>
        <div className="space-y-1">
          <label htmlFor={classId} className="text-xs font-semibold text-[#475569]">
            Classification
          </label>
          <select
            id={classId}
            value={classification}
            onChange={(e) => setClassification(e.target.value as "confidential" | "internal")}
            className="rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 text-sm"
          >
            <option value="confidential">Confidential (PQC required)</option>
            <option value="internal">Internal</option>
          </select>
        </div>
      </div>
      {files.length > 0 && (
        <p className={`text-xs ${tooLarge ? "text-rose-700" : "text-[#475569]"}`}>
          <Paperclip className="mr-1 inline h-3 w-3" aria-hidden="true" />
          {files.length} file(s), {formatBytes(totalBytes)}
          {tooLarge ? " exceeds the 10 MiB lab limit" : ""}
        </p>
      )}
      <Button onClick={() => void send()} disabled={sending || toList.length === 0 || invalid.length > 0 || tooLarge || !subject.trim()}>
        <Send className="h-4 w-4" aria-hidden="true" />
        {sending ? "Protecting…" : "Protect & send"}
      </Button>
      <BridgeErrorNote error={error} />
      {result && <SendResultView result={result} />}
    </div>
  );
}

// ---- Bob: inbox & reader ----------------------------------------------------------------------

function useInbox(client: BridgeClient | null, enabled: boolean) {
  const [items, setItems] = useState<InboxItem[]>([]);
  const [error, setError] = useState<unknown>(null);
  const refresh = useCallback(async () => {
    if (!client) return;
    try {
      setItems(await client.inbox());
      setError(null);
    } catch (err) {
      setError(err);
    }
  }, [client]);
  useEffect(() => {
    if (!enabled) return;
    void refresh();
    const t = setInterval(() => void refresh(), INBOX_POLL_MS);
    return () => clearInterval(t);
  }, [enabled, refresh]);
  return { items, error, refresh };
}

function Reader({ client, item, onClose }: { client: BridgeClient; item: InboxItem; onClose: () => void }) {
  // Decrypted content lives only in this component's state and is dropped on close/unmount.
  const [view, setView] = useState<MessageView | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [downloadError, setDownloadError] = useState<unknown>(null);

  useEffect(() => {
    let cancelled = false;
    setView(null);
    setError(null);
    client.open(item.message_id).then(
      (v) => !cancelled && setView(v),
      (err) => !cancelled && setError(err),
    );
    return () => {
      cancelled = true;
      setView(null);
    };
  }, [client, item.message_id]);

  return (
    <div className="space-y-3 rounded-xl border border-[#E2EBF8] p-4" aria-label="Message reader" role="region">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-[#0B1A33]">{view?.subject ?? item.subject ?? "(subject not decrypted)"}</div>
          <div className="text-xs text-[#64748B]">
            from {item.from} · {formatDateTime(item.received_at)}
          </div>
        </div>
        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close message">
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
      {error ? (
        <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-900">
          <div className="font-semibold">Not decrypted ({error instanceof BridgeError ? error.code : "error"})</div>
          <p className="mt-0.5">{error instanceof Error ? error.message : String(error)}</p>
          <p className="mt-0.5 text-xs font-medium">Fail-closed: no plaintext was released or rendered.</p>
        </div>
      ) : !view ? (
        <p role="status" className="text-sm text-[#64748B]">
          Verifying signature and decrypting locally…
        </p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <MailStateBadge state={view.state} />
            <span>{view.profile}</span>
            {view.sender_fingerprint && <span className="font-mono text-[#475569]">signer {shortHash(view.sender_fingerprint, 20)}</span>}
          </div>
          {/* Rendered strictly as text: never HTML, no remote resources. */}
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-[#F8FAFF] p-3 font-sans text-sm text-[#0B1A33]">{view.body_text}</pre>
          {view.attachments.length > 0 && (
            <ul className="space-y-1">
              {view.attachments.map((a) => (
                <li key={a.attachment_id} className="flex flex-wrap items-center gap-2 text-xs">
                  <Paperclip className="h-3 w-3" aria-hidden="true" />
                  <span className="font-medium">{a.filename}</span>
                  <span className="text-[#64748B]">{formatBytes(a.size_bytes)}</span>
                  <span className="font-mono text-[#64748B]">sha256 {shortHash(a.sha256, 16)}</span>
                  <Button
                    size="sm"
                    variant="secondary"
                    aria-label={`Download ${a.filename}`}
                    onClick={() =>
                      client.attachment(view.message_id, a.attachment_id).then(
                        (blob) => saveBlob(blob, a.filename),
                        (err) => setDownloadError(err),
                      )
                    }
                  >
                    <Download className="h-3 w-3" aria-hidden="true" />
                    Save
                  </Button>
                </li>
              ))}
            </ul>
          )}
          <BridgeErrorNote error={downloadError} />
        </>
      )}
    </div>
  );
}

function InboxPanel({
  client,
  enabled,
  onOpened,
}: {
  client: BridgeClient;
  enabled: boolean;
  onOpened?: (item: InboxItem) => void;
}) {
  const inbox = useInbox(client, enabled);
  const [openId, setOpenId] = useState<string | null>(null);
  const open = inbox.items.find((i) => i.message_id === openId) ?? null;
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-[#0B1A33]">Inbox</h3>
        <Button size="sm" variant="ghost" onClick={() => void inbox.refresh()}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </Button>
      </div>
      <BridgeErrorNote error={inbox.error} />
      {inbox.items.length === 0 ? (
        <p role="status" className="rounded-xl border border-dashed border-[#CBD8EC] p-4 text-center text-sm text-[#64748B]">
          No messages yet.
        </p>
      ) : (
        <ul aria-label="Inbox messages" className="divide-y divide-[#EDF2FA] rounded-xl border border-[#E2EBF8]">
          {inbox.items.map((m) => (
            <li key={m.message_id}>
              <button
                type="button"
                onClick={() => {
                  setOpenId(m.message_id);
                  onOpened?.(m);
                }}
                aria-current={openId === m.message_id ? "true" : undefined}
                className="flex w-full flex-col gap-1 px-3 py-2 text-left hover:bg-[#F5F8FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]"
              >
                <span className="flex flex-wrap items-center gap-2">
                  <MailStateBadge state={m.state} />
                  <span className="text-sm font-medium text-[#0B1A33]">{m.subject ?? "(not decrypted)"}</span>
                  {m.attachment_count > 0 && <Paperclip className="h-3 w-3 text-[#64748B]" aria-label={`${m.attachment_count} attachment(s)`} />}
                </span>
                <span className="text-xs text-[#64748B]">
                  {m.from} · {formatDateTime(m.received_at)}
                </span>
                {m.state !== "verified" && m.reason && (
                  <span className="text-xs text-rose-800">
                    <span className="font-mono">{m.reason_code}</span>: {m.reason}
                  </span>
                )}
              </button>
            </li>
          ))}
        </ul>
      )}
      {open && <Reader client={client} item={open} onClose={() => setOpenId(null)} />}
    </div>
  );
}

// ---- Relay evidence & lab attacks (S08) --------------------------------------------------------

function LabPanel({
  sender,
  outbox,
  onInjected,
}: {
  sender: BridgeClient;
  outbox: SendResult[];
  onInjected: (kind: InjectKind) => void;
}) {
  const selectId = useId();
  const delivered = outbox.filter((o) => o.envelope_sha256);
  const [selected, setSelected] = useState<string>("");
  const [evidence, setEvidence] = useState<RelayEvidence | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const current = delivered.find((d) => d.message_id === selected) ?? delivered[0];

  const run = async (fn: () => Promise<void>) => {
    setError(null);
    setNotice(null);
    try {
      await fn();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Relay evidence &amp; lab attacks</CardTitle>
          <CardDescription>Inspect what Postfix/Dovecot actually stored, then tamper with or replay that envelope (S08). Lab mode only.</CardDescription>
        </div>
        <FlaskConical className="h-5 w-5 text-[#0A66FF]" aria-hidden="true" />
      </CardHeader>
      <CardContent className="space-y-3">
        {delivered.length === 0 ? (
          <p className="text-sm text-[#64748B]">Send a protected message first.</p>
        ) : (
          <>
            <div className="flex flex-wrap items-end gap-2">
              <div className="space-y-1">
                <label htmlFor={selectId} className="text-xs font-semibold text-[#475569]">
                  Delivered message
                </label>
                <select
                  id={selectId}
                  value={current?.message_id ?? ""}
                  onChange={(e) => {
                    setSelected(e.target.value);
                    setEvidence(null);
                  }}
                  className="rounded-full border border-[#CBD8EC] bg-white px-3 py-1.5 font-mono text-xs"
                >
                  {delivered.map((d) => (
                    <option key={d.message_id} value={d.message_id}>
                      {d.message_id.slice(0, 8)} · {formatDateTime(d.submitted_at)}
                    </option>
                  ))}
                </select>
              </div>
              <Button size="sm" variant="secondary" onClick={() => void run(async () => setEvidence(await sender.relayEvidence(current!.message_id)))}>
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                Inspect relay copy
              </Button>
              {(["tamper", "replay"] as InjectKind[]).map((kind) => (
                <Button
                  key={kind}
                  size="sm"
                  variant="danger"
                  onClick={() =>
                    void run(async () => {
                      await sender.inject(current!.message_id, kind);
                      setNotice(kind === "tamper" ? "Tampered copy delivered to the recipient's mailbox." : "Replayed copy delivered to the recipient's mailbox.");
                      onInjected(kind);
                    })
                  }
                >
                  <ShieldX className="h-3.5 w-3.5" aria-hidden="true" />
                  {kind === "tamper" ? "Tamper ciphertext (S08)" : "Replay envelope (S08)"}
                </Button>
              ))}
            </div>
            {notice && (
              <p role="status" className="text-xs font-medium text-[#475569]">
                {notice} Check Bob's inbox.
              </p>
            )}
            <BridgeErrorNote error={error} />
            {evidence && (
              <div className="space-y-1 rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">Relay copy</span>
                  <span className="font-mono">{evidence.content_type}</span>
                  <span>{formatBytes(evidence.size_bytes)}</span>
                  {evidence.plaintext_found ? (
                    <span className="rounded-full bg-rose-50 px-2 py-0.5 font-semibold text-rose-800">Plaintext found on relay</span>
                  ) : (
                    <span className="rounded-full bg-emerald-50 px-2 py-0.5 font-semibold text-emerald-800">No plaintext on relay</span>
                  )}
                </div>
                <div className="font-mono">sha256 {evidence.relay_copy_sha256}</div>
                <div>Searched for: {evidence.checked_markers.join(" · ") || "(nothing to search)"}</div>
                <div className="font-mono text-[#475569]">first bytes: {evidence.sample_hex}</div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ---- Page -------------------------------------------------------------------------------------

export function MailPage() {
  const aliceRes = resolveBridge("alice");
  const bobRes = resolveBridge("bob");
  const alice = useBridgeStatus(aliceRes.client);
  const bob = useBridgeStatus(bobRes.client);
  const synthetic = Boolean(aliceRes.client?.synthetic || bobRes.client?.synthetic);
  const [outbox, setOutbox] = useState<SendResult[]>([]);
  const [inboxNonce, setInboxNonce] = useState(0);

  const refreshOutbox = useCallback(async () => {
    if (!aliceRes.client) return;
    try {
      setOutbox(await aliceRes.client.outbox());
    } catch {
      /* surfaced by the status check */
    }
  }, [aliceRes.client]);

  const [flowState, setFlowState] = useState<MailFlowState>({
    scenario: "idle",
    source: "walkthrough",
  });

  const selectWalkthrough = (scenario: MailFlowScenario) => {
    setFlowState({
      scenario,
      source: "walkthrough",
      recipient: scenario === "held" ? "carol@lab.cipheriq.test" : "bob@cipheriq.test",
    });
  };

  useEffect(() => {
    if (alice.status) void refreshOutbox();
  }, [alice.status, refreshOutbox]);

  return (
    <section className="space-y-6">
      <PageHeader
        title="Secure Mail"
        description="See how CipherIQ protects email on Alice and Bob's devices before anything touches the mail server."
      />

      <TechnicalDetails summary="Technical details · Mail bridge & zero central plaintext guarantee">
        <p>
          Alice (<span className="font-mono">127.0.0.1:8101</span>) and Bob (<span className="font-mono">127.0.0.1:8102</span>) talk to your browser strictly over loopback using <span className="font-mono">HYBRID_PQC_V1</span>. The central backend never receives plaintext or private keys.
        </p>
      </TechnicalDetails>

      <div
        role="note"
        className={`rounded-xl border p-3 text-sm ${synthetic ? "border-amber-200 bg-amber-50 text-amber-950" : "border-[#BFD6FF] bg-[#EEF4FF] text-[#0B1A33]"}`}
      >
        {synthetic
          ? "SYNTHETIC BRIDGE (mock mode): no cryptography is performed and nothing leaves this tab. States mirror contracts/endpoint-bridge.md so the journey can be rehearsed."
          : "Plaintext exists only between this tab and your local endpoint. It is not cached, stored or logged by the console; closing a message discards it."}
      </div>

      <MailSecurityFlow state={flowState} onSelectWalkthrough={selectWalkthrough} />

      <div className="grid gap-6 xl:grid-cols-2">
        <Card>
          {aliceRes.client ? (
            <>
              <EndpointHeader persona="alice" client={aliceRes.client} bridge={alice} />
              <CardContent className="space-y-4">
                {alice.status ? (
                  <ComposePanel
                    client={aliceRes.client}
                    onSent={(result) => {
                      setFlowState({
                        scenario: result.state === "held" ? "held" : "protected",
                        source: "live",
                        recipient: result.recipients[0]?.email ?? null,
                        envelopeSha256: result.envelope_sha256,
                        reason: result.reason,
                        messageId: result.message_id,
                      });
                      void refreshOutbox();
                      setInboxNonce((n) => n + 1);
                    }}
                  />
                ) : alice.error ? (
                  <Unreachable persona="alice" error={alice.error} />
                ) : (
                  <p role="status" className="text-sm text-[#64748B]">
                    Connecting to the local endpoint…
                  </p>
                )}
              </CardContent>
            </>
          ) : (
            <CardContent>
              <BridgeErrorNote error={aliceRes.error} />
            </CardContent>
          )}
        </Card>

        <Card>
          {bobRes.client ? (
            <>
              <EndpointHeader persona="bob" client={bobRes.client} bridge={bob} />
              <CardContent>
                {bob.status ? (
                  <InboxPanel
                    key={inboxNonce}
                    client={bobRes.client}
                    enabled
                    onOpened={(item) =>
                      setFlowState({
                        scenario: item.state === "verified" ? "verified" : "tampered",
                        source: "live",
                        recipient: bob.status?.identity ?? null,
                        reason: item.reason,
                        messageId: item.message_id,
                      })
                    }
                  />
                ) : bob.error ? (
                  <Unreachable persona="bob" error={bob.error} />
                ) : (
                  <p role="status" className="text-sm text-[#64748B]">
                    Connecting to the local endpoint…
                  </p>
                )}
              </CardContent>
            </>
          ) : (
            <CardContent>
              <BridgeErrorNote error={bobRes.error} />
            </CardContent>
          )}
        </Card>
      </div>

      {aliceRes.client && alice.status?.lab_mode && (
        <LabPanel
          sender={aliceRes.client}
          outbox={outbox}
          onInjected={(kind) => {
            setFlowState({
              scenario: "tampered",
              source: "live",
              reason:
                kind === "tamper"
                  ? "A tampered copy was injected into Bob's mailbox — open it in Inbox to inspect the rejection."
                  : "A replayed copy was injected into Bob's mailbox — replay detection blocks duplicate acceptance.",
            });
            setInboxNonce((n) => n + 1);
          }}
        />
      )}
    </section>
  );
}
