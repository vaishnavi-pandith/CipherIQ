/**
 * Client for the local endpoint mail bridge (contracts/endpoint-bridge.md).
 *
 * Plaintext only ever travels between this tab and a loopback endpoint. This module never logs,
 * never persists (no localStorage/sessionStorage/IndexedDB) and never calls the central API.
 */
import type {
  BridgePersona,
  BridgeSession,
  BridgeStatus,
  ComposeRequest,
  InboxItem,
  InjectKind,
  MessageView,
  RecipientCapability,
  RelayEvidence,
  SendResult,
} from "@/types/bridge";

export const BRIDGE_SESSION_HEADER = "X-CipherIQ-Bridge-Session";
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

export class BridgeError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "BridgeError";
    this.status = status;
    this.code = code;
  }
}

export interface BridgeClient {
  persona: BridgePersona;
  baseUrl: string;
  /** True for the in-browser synthetic bridge (mock mode). */
  synthetic: boolean;
  status(): Promise<BridgeStatus>;
  capability(email: string): Promise<RecipientCapability>;
  send(req: ComposeRequest, idempotencyKey: string): Promise<SendResult>;
  outbox(): Promise<SendResult[]>;
  inbox(): Promise<InboxItem[]>;
  open(messageId: string): Promise<MessageView>;
  attachment(messageId: string, attachmentId: string): Promise<Blob>;
  inject(messageId: string, kind: InjectKind): Promise<{ injected_message_id: string }>;
  relayEvidence(messageId: string): Promise<RelayEvidence>;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

/**
 * The bridge receives plaintext, so its URL must be loopback. A misconfigured remote URL would
 * send mail content off the machine; refuse it instead of trying.
 */
export function assertLoopbackUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new BridgeError(0, "BRIDGE_URL_INVALID", `Bridge URL is not a valid URL: ${raw}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new BridgeError(0, "BRIDGE_URL_INVALID", "Bridge URL must be http(s)");
  }
  if (!LOOPBACK_HOSTS.has(url.hostname)) {
    throw new BridgeError(0, "BRIDGE_NOT_LOOPBACK", `Refusing non-loopback bridge host '${url.hostname}': plaintext must stay on this machine`);
  }
  return url.origin;
}

/** Split "a@x, b@y; c@z" into trimmed, de-duplicated, lower-cased addresses. */
export function parseAddresses(input: string): string[] {
  return [...new Set(input.split(/[,;\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean))];
}

export function isEmail(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

/** Read a File as base64 without data-URL prefix (lab-sized attachments only). */
export async function fileToBase64(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  return btoa(binary);
}

/** Save a blob via a temporary object URL; never rendered inline (attachments are untrusted). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename.replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_") || "attachment.bin";
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function readError(res: Response): Promise<BridgeError> {
  let code = `HTTP_${res.status}`;
  let message = res.statusText || "Bridge request failed";
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } };
    if (body.error?.code) code = body.error.code;
    if (body.error?.message) message = body.error.message;
  } catch {
    /* non-JSON error: keep the status line */
  }
  return new BridgeError(res.status, code, message);
}

export function createHttpBridgeClient(persona: BridgePersona, rawBaseUrl: string, fetchImpl: typeof fetch = fetch): BridgeClient {
  const origin = assertLoopbackUrl(rawBaseUrl);
  const base = `${origin}/bridge/v1`;
  let session: BridgeSession | null = null;
  let opening: Promise<BridgeSession> | null = null;

  const openSession = (): Promise<BridgeSession> => {
    if (opening) return opening;
    opening = (async () => {
      let res: Response;
      try {
        res = await fetchImpl(`${base}/session`, { method: "POST", credentials: "omit", cache: "no-store" });
      } catch {
        throw new BridgeError(0, "BRIDGE_UNREACHABLE", `No local endpoint is answering at ${origin}`);
      }
      if (!res.ok) throw await readError(res);
      session = (await res.json()) as BridgeSession;
      return session;
    })().finally(() => {
      opening = null;
    });
    return opening;
  };

  const request = async (path: string, init: RequestInit = {}, retried = false): Promise<Response> => {
    const s = session && Date.parse(session.expires_at) > Date.now() + 5000 ? session : await openSession();
    const headers = new Headers(init.headers);
    headers.set(BRIDGE_SESSION_HEADER, s.session_token);
    let res: Response;
    try {
      res = await fetchImpl(`${base}${path}`, { ...init, headers, credentials: "omit", cache: "no-store" });
    } catch {
      throw new BridgeError(0, "BRIDGE_UNREACHABLE", `No local endpoint is answering at ${origin}`);
    }
    if (res.status === 401 && !retried) {
      session = null;
      return request(path, init, true);
    }
    if (!res.ok) throw await readError(res);
    return res;
  };

  const getJson = async <T>(path: string): Promise<T> => (await request(path)).json() as Promise<T>;
  const postJson = async <T>(path: string, body: unknown, extra: Record<string, string> = {}): Promise<T> =>
    (await request(path, { method: "POST", headers: { "Content-Type": "application/json", ...extra }, body: JSON.stringify(body) })).json() as Promise<T>;

  return {
    persona,
    baseUrl: origin,
    synthetic: false,
    status: () => getJson<BridgeStatus>("/status"),
    capability: (email) => getJson<RecipientCapability>(`/recipients/${encodeURIComponent(email)}`),
    send: (req, idempotencyKey) => postJson<SendResult>("/messages", req, { "Idempotency-Key": idempotencyKey }),
    outbox: async () => (await getJson<{ items: SendResult[] }>("/outbox")).items,
    inbox: async () => (await getJson<{ items: InboxItem[] }>("/inbox")).items,
    open: (id) => getJson<MessageView>(`/messages/${encodeURIComponent(id)}`),
    attachment: async (id, attachmentId) =>
      (await request(`/messages/${encodeURIComponent(id)}/attachments/${encodeURIComponent(attachmentId)}`)).blob(),
    inject: (id, kind) => postJson<{ injected_message_id: string }>("/lab/inject", { message_id: id, kind }),
    relayEvidence: (id) => getJson<RelayEvidence>(`/lab/relay-evidence/${encodeURIComponent(id)}`),
  };
}
