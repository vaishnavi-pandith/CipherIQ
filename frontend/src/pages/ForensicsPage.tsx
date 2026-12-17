import { useQueryClient } from "@tanstack/react-query";
import { Download, Eye, EyeOff, FileUp, HelpCircle, ListFilter } from "lucide-react";
import { useEffect, useId, useRef, useState, type ChangeEvent } from "react";
import { useLocation } from "react-router-dom";
import type { Schemas } from "@/api/client";
import { ApiError } from "@/api/errors";
import { isTerminalJob, useCaptures, useFindings, useJob, useSession, useSessions, useUploadCapture } from "@/api/hooks";
import { HashText } from "@/components/HashText";
import { KeyValueList } from "@/components/KeyValueList";
import { PageHeader } from "@/components/PageHeader";
import { QueryState } from "@/components/QueryState";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import { TruncationNotice } from "@/components/TruncationNotice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Sheet } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/cn";
import { CAPTURE_EXTENSIONS, LAB_SCOPE_ID, MAX_CAPTURE_BYTES, MOCK_SCOPE_ID } from "@/lib/constants";
import { USE_MOCKS } from "@/lib/env";
import { downloadJson, formatBytes, formatDateTime } from "@/lib/format";
import { precheckCapture, sha256Hex } from "@/lib/pcap";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Canonical TLS field order (docs/specs/forensics.md); unlisted fields follow alphabetically. */
const TLS_FIELD_ORDER = [
  "starttls_offered",
  "starttls_completed",
  "tls_version",
  "cipher_suite",
  "negotiated_group",
  "key_exchange_class",
  "forward_secrecy",
  "certificate_subject",
  "certificate_chain_valid",
];

export function VisibilityBadge({ visibility }: { visibility: string }) {
  if (visibility === "full") {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700">
        <Eye className="h-3.5 w-3.5" aria-hidden="true" /> Full visibility
      </span>
    );
  }
  if (visibility === "partial") {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-semibold text-amber-800">
        <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> Partial visibility
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-600">
      <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" /> Visibility unknown
    </span>
  );
}

export function ForensicsPage() {
  const location = useLocation();
  const initialSession = (location.state as { sessionId?: string } | null)?.sessionId ?? null;
  const [selectedCapture, setSelectedCapture] = useState<string | null>(null);
  const [openSession, setOpenSession] = useState<string | null>(initialSession);

  return (
    <section className="space-y-6">
      <PageHeader
        title="Packet & TLS Forensics"
        description="Upload lab captures, follow ingestion, and inspect deterministic protocol/TLS observations. Fields that cannot be observed passively are labelled Unknown, never assumed secure."
      />
      <UploadCard onIngested={setSelectedCapture} />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-5">
        <div className="xl:col-span-2">
          <CapturesCard selected={selectedCapture} onSelect={setSelectedCapture} />
        </div>
        <div className="xl:col-span-3">
          <SessionsCard captureId={selectedCapture} onClearCapture={() => setSelectedCapture(null)} onOpen={setOpenSession} />
        </div>
      </div>
      <SessionSheet sessionId={openSession} onClose={() => setOpenSession(null)} />
    </section>
  );
}

// ---- Upload -------------------------------------------------------------------------------

function UploadCard({ onIngested }: { onIngested: (captureId: string) => void }) {
  const fileInputId = useId();
  const scopeInputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [scopeId, setScopeId] = useState(USE_MOCKS ? MOCK_SCOPE_ID : LAB_SCOPE_ID);
  const [localHash, setLocalHash] = useState<string | null>(null);
  const [idempotencyKey, setIdempotencyKey] = useState<string>(() => crypto.randomUUID());
  const queryClient = useQueryClient();
  const upload = useUploadCapture();
  const job = useJob(upload.data?.job_id ?? null);
  const notifiedRef = useRef<string | null>(null);

  const jobDone = job.data?.status === "succeeded" || job.data?.status === "completed";
  const acceptedCaptureId = upload.data?.capture_id;
  useEffect(() => {
    // Once ingest succeeds, select the new capture and refresh dependent views (once per capture).
    if (jobDone && acceptedCaptureId && notifiedRef.current !== acceptedCaptureId) {
      notifiedRef.current = acceptedCaptureId;
      void queryClient.invalidateQueries({
        predicate: (q) =>
          q.queryKey.some((part) =>
            typeof part === "string" &&
            ["captures", "sessions", "findings", "assets", "risk-posture", "quantum-readiness"].includes(part),
          ),
      });
      onIngested(acceptedCaptureId);
    }
  }, [jobDone, acceptedCaptureId, onIngested, queryClient]);

  const onFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0] ?? null;
    upload.reset();
    setLocalHash(null);
    setIdempotencyKey(crypto.randomUUID()); // new file → new idempotency key; retries of the same file reuse it
    setFile(null);
    setCheckError(null);
    if (!selected) return;
    const check = await precheckCapture(selected);
    if (!check.ok) {
      setCheckError(check.reason);
      return;
    }
    setFile(selected);
  };

  const scopeValid = UUID_RE.test(scopeId.trim());
  const busy = upload.isPending || (Boolean(upload.data) && !isTerminalJob(job.data?.status) && !job.isError);

  const submit = async () => {
    if (!file || !scopeValid) return;
    const hash = await sha256Hex(file);
    setLocalHash(hash);
    upload.mutate({ file, scopeId: scopeId.trim(), idempotencyKey });
  };

  const uploadError = upload.error instanceof ApiError ? upload.error : null;
  const hashMatches = upload.data && localHash ? upload.data.sha256 === localHash : null;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Upload capture</CardTitle>
          <CardDescription>
            {CAPTURE_EXTENSIONS.join(" / ")} up to {formatBytes(MAX_CAPTURE_BYTES)}. Captures are untrusted input: they are hashed, stored by hash and parsed server-side; packet payloads are never shown here.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor={fileInputId} className="text-xs font-semibold text-[#475569]">
              Capture file
            </label>
            <input
              ref={inputRef}
              id={fileInputId}
              type="file"
              accept={CAPTURE_EXTENSIONS.join(",")}
              onChange={(e) => void onFileChange(e)}
              aria-describedby={checkError ? `${fileInputId}-error` : undefined}
              className="block w-full text-sm text-[#475569] file:mr-3 file:rounded-full file:border file:border-[#CBD8EC] file:bg-[#EEF4FF] file:px-3.5 file:py-1.5 file:text-xs file:font-semibold file:text-[#0A66FF] hover:file:bg-[#DCE7FA] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]"
            />
            {checkError && (
              <p id={`${fileInputId}-error`} role="alert" className="text-xs font-medium text-rose-700">
                {checkError}
              </p>
            )}
            {file && (
              <p className="text-xs text-[#64748B]">
                {file.name} · {formatBytes(file.size)} · signature OK
              </p>
            )}
          </div>
          <div className="space-y-1.5">
            <label htmlFor={scopeInputId} className="text-xs font-semibold text-[#475569]">
              Authorized scope ID
            </label>
            <input
              id={scopeInputId}
              value={scopeId}
              onChange={(e) => setScopeId(e.target.value)}
              readOnly={USE_MOCKS}
              placeholder="00000000-0000-0000-0000-000000000000"
              aria-invalid={scopeId !== "" && !scopeValid}
              aria-describedby={`${scopeInputId}-help`}
              className="w-full rounded-xl border border-[#CBD8EC] bg-[#F8FAFF] px-3 py-1.5 font-mono text-xs text-[#0B1A33] focus-visible:border-[#0A66FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]/30 read-only:opacity-75"
            />
            <p id={`${scopeInputId}-help`} className="text-xs text-[#64748B]">
              {USE_MOCKS
                ? "Synthetic lab scope (mock mode)."
                : "Captures must belong to a registered, authorized scope. Set VITE_LAB_SCOPE_ID or paste the scope UUID."}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void submit()} disabled={!file || !scopeValid || busy}>
            <FileUp className="h-4 w-4" aria-hidden="true" />
            {upload.isPending ? "Uploading…" : "Upload & ingest"}
          </Button>
          {uploadError && (
            <span role="alert" className="text-sm font-medium text-rose-700">
              Upload failed ({uploadError.code}): {uploadError.message}
              {uploadError.requestId ? ` · request_id ${uploadError.requestId}` : ""}
            </span>
          )}
        </div>

        {upload.data && (
          <div className="space-y-3 rounded-xl border border-[#E2EBF8] bg-[#F8FAFF] p-3.5 text-sm">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <span className="text-[#475569]">
                Server SHA-256: <HashText value={upload.data.sha256} label="server SHA-256" />
              </span>
              {localHash && (
                <span className="text-[#475569]">
                  Local SHA-256: <HashText value={localHash} label="local SHA-256" />
                </span>
              )}
              {hashMatches === true && <StatusBadge status="verified" label="Evidence hash matches local file" />}
              {hashMatches === false && <StatusBadge status="failed" label="Evidence hash mismatch" />}
            </div>
            <JobProgress job={job.data} isError={job.isError} error={job.error} />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function JobProgress({ job, isError, error }: { job?: Schemas["JobStatusResponse"]; isError: boolean; error: unknown }) {
  if (isError) {
    const err = error instanceof ApiError ? error : null;
    return (
      <p role="alert" className="font-medium text-rose-700">
        Could not read job status{err ? ` (${err.code})` : ""}.
      </p>
    );
  }
  const progress = job?.progress ?? 0;
  const status = job?.status ?? "queued";
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs text-[#475569]">
        <span>
          Ingest job: <span className="font-semibold text-[#0B1A33]">{status}</span>
          {job?.error_code ? ` · ${job.error_code}` : ""}
        </span>
        <span className="font-semibold tabular-nums">{progress}%</span>
      </div>
      <div
        role="progressbar"
        aria-label="Capture ingest progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progress}
        className="h-2 w-full overflow-hidden rounded-full bg-[#E2EBF8]"
      >
        <div
          className={cn("h-full transition-all", status === "failed" ? "bg-rose-600" : "bg-[#0A66FF]")}
          style={{ width: `${progress}%` }}
        />
      </div>
      <p aria-live="polite" className="sr-only">
        Ingest {status}, {progress} percent
      </p>
    </div>
  );
}

// ---- Captures -----------------------------------------------------------------------------

function CapturesCard({ selected, onSelect }: { selected: string | null; onSelect: (id: string) => void }) {
  const captures = useCaptures();
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Captures</CardTitle>
          <CardDescription>Select a capture to filter the session timeline.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <QueryState
          query={captures}
          resource="captures"
          isEmpty={(d) => d.items.length === 0}
          emptyMessage="No captures uploaded for this tenant yet."
        >
          {(data) => (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>File</TableHead>
                    <TableHead>SHA-256</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.items.map((c) => (
                    <TableRow key={c.id} className={cn(selected === c.id && "bg-[#EEF4FF]")}>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => onSelect(c.id)}
                          aria-pressed={selected === c.id}
                          className="text-left font-semibold text-[#0A66FF] underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#0A66FF]"
                        >
                          {c.filename}
                        </button>
                        <div className="text-xs text-[#64748B]">{formatDateTime(c.created_at)}</div>
                      </TableCell>
                      <TableCell>
                        <HashText value={c.sha256} chars={10} label={`SHA-256 of ${c.filename}`} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap">{formatBytes(c.size_bytes)}</TableCell>
                      <TableCell>{c.status}</TableCell>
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
  );
}

// ---- Sessions -----------------------------------------------------------------------------

function SessionsCard({
  captureId,
  onClearCapture,
  onOpen,
}: {
  captureId: string | null;
  onClearCapture: () => void;
  onOpen: (id: string) => void;
}) {
  const sessions = useSessions(captureId ? { capture_id: captureId } : {});
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Session timeline</CardTitle>
          <CardDescription>
            Passive capture evidence in observation order; historical observations, not a live probe.
          </CardDescription>
        </div>
        {captureId && (
          <Button variant="ghost" size="sm" onClick={onClearCapture}>
            <ListFilter className="h-3.5 w-3.5" aria-hidden="true" /> Show all captures
          </Button>
        )}
      </CardHeader>
      <CardContent>
        <QueryState
          query={sessions}
          resource="sessions"
          isEmpty={(d) => d.items.length === 0}
          emptyMessage={captureId ? "No sessions parsed from this capture yet." : "No sessions observed for this tenant yet."}
        >
          {(data) => (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Observed</TableHead>
                    <TableHead>Protocol</TableHead>
                    <TableHead>Source → destination</TableHead>
                    <TableHead>Visibility</TableHead>
                    <TableHead>
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.items.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="whitespace-nowrap">{formatDateTime(s.observed_at)}</TableCell>
                      <TableCell className="font-medium">{s.protocol}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {s.src_ip} → {s.dst_ip}:{s.dst_port}
                      </TableCell>
                      <TableCell>
                        <VisibilityBadge visibility={s.visibility} />
                      </TableCell>
                      <TableCell>
                        <Button variant="secondary" size="sm" onClick={() => onOpen(s.id)} aria-label={`Inspect ${s.protocol} session to ${s.dst_ip}:${s.dst_port}`}>
                          Inspect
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
  );
}

function SessionSheet({ sessionId, onClose }: { sessionId: string | null; onClose: () => void }) {
  const session = useSession(sessionId);
  const findings = useFindings({ session_id: sessionId ?? undefined }, { enabled: Boolean(sessionId) });

  return (
    <Sheet
      open={Boolean(sessionId)}
      onOpenChange={(open) => !open && onClose()}
      title="Session detail"
      description="Observed protocol and TLS fields with evidence locators."
    >
      <QueryState query={session} resource="session">
        {(s) => (
          <div className="space-y-6">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-lg font-bold text-[#0B1A33]">{s.protocol}</span>
                <VisibilityBadge visibility={s.visibility} />
              </div>
              <p className="font-mono text-xs text-[#334155]">
                {s.src_ip} → {s.dst_ip}:{s.dst_port} · {s.stream_id}
              </p>
              <p className="text-xs text-[#64748B]">Observed {formatDateTime(s.observed_at)} (historical capture evidence)</p>
            </div>

            <div>
              <h3 className="mb-2 text-sm font-semibold text-[#0B1A33]">Protocol & TLS observations</h3>
              <KeyValueList
                data={s.tls_fields ?? {}}
                order={TLS_FIELD_ORDER}
                reasons={Object.fromEntries(TLS_FIELD_ORDER.map((k) => [k, "Not present in the parsed capture"]))}
              />
              <p className="mt-2 text-xs text-[#64748B]">
                A modern cipher suite says nothing about post-quantum key establishment; classical key exchange is reported separately.
              </p>
            </div>

            <div>
              <h3 className="mb-2 text-sm font-semibold text-[#0B1A33]">Evidence locators</h3>
              {(s.evidence_locators ?? []).length === 0 ? (
                <p className="text-sm text-[#64748B]">No evidence locators recorded.</p>
              ) : (
                <ul className="space-y-1">
                  {(s.evidence_locators ?? []).map((loc) => (
                    <li key={loc} className="break-all font-mono text-xs text-[#334155]">
                      {loc}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-sm font-semibold text-[#0B1A33]">Findings for this session</h3>
              <QueryState query={findings} resource="findings" skeletonRows={2} isEmpty={(d) => d.items.length === 0} emptyMessage="No findings raised for this session.">
                {(data) => (
                  <ul className="space-y-2">
                    {data.items.map((f) => (
                      <li key={f.id} className="flex flex-wrap items-center gap-2 text-sm">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-mono text-xs font-semibold text-[#0B1A33]">{f.rule_id}</span>
                        <span className="text-[#475569]">{f.category}</span>
                        {f.unknown_reason && <span className="text-xs text-[#64748B]">· {f.unknown_reason}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </QueryState>
            </div>

            <Button variant="secondary" size="sm" onClick={() => downloadJson(`session-${s.id}.json`, s)}>
              <Download className="h-3.5 w-3.5" aria-hidden="true" /> Export JSON (metadata only)
            </Button>
          </div>
        )}
      </QueryState>
    </Sheet>
  );
}
