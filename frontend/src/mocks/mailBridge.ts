/**
 * SYNTHETIC local mail bridge for mock mode (contracts/endpoint-bridge.md).
 *
 * Performs NO cryptography: the "envelope" is random bytes sized like a HYBRID_PQC_V1 envelope.
 * It exists so the /mail journey (verified, held S09, tamper/replay S08, relay evidence) can be
 * demonstrated and tested offline, and the UI labels it as synthetic.
 */
import { BridgeError, MAX_ATTACHMENT_BYTES, isEmail, type BridgeClient } from "@/lib/mailBridge";
import type {
  AttachmentMeta,
  BridgePersona,
  BridgeStatus,
  ComposeRequest,
  InboxItem,
  OutboundState,
  RecipientCapability,
  SendResult,
} from "@/types/bridge";

const fp = (seed: string) => "SHA256:" + seed.repeat(Math.ceil(64 / seed.length)).slice(0, 43);

/** Same synthetic directory as the /keys fixtures: alice/bob active, carol revoked. */
const DIRECTORY: Record<string, RecipientCapability> = {
  "alice@lab.cipheriq.test": { email: "alice@lab.cipheriq.test", status: "capable", profile: "HYBRID_PQC_V1", fingerprint: fp("a1ce"), key_epoch: 2, reason: null },
  "bob@lab.cipheriq.test": { email: "bob@lab.cipheriq.test", status: "capable", profile: "HYBRID_PQC_V1", fingerprint: fp("b0b"), key_epoch: 1, reason: null },
  "carol@lab.cipheriq.test": { email: "carol@lab.cipheriq.test", status: "revoked", profile: "HYBRID_PQC_V1", fingerprint: fp("ca401"), key_epoch: 1, reason: "Key epoch 1 revoked in the central key directory" },
};

const PERSONA_EMAIL: Record<BridgePersona, string> = { alice: "alice@lab.cipheriq.test", bob: "bob@lab.cipheriq.test" };
const PORT: Record<BridgePersona, number> = { alice: 8101, bob: 8102 };

/** Approximate HYBRID_PQC_V1 overhead: ML-KEM-768 ct (1088) + X25519 (32) + ML-DSA-65 sig (3309) + GCM nonce/tag (28). */
const ENVELOPE_OVERHEAD = 1088 + 32 + 3309 + 28;

interface StoredAttachment extends AttachmentMeta {
  bytes: Uint8Array;
}

interface Stored {
  messageId: string;
  from: string;
  subject: string;
  body: string;
  attachments: StoredAttachment[];
  envelope: Uint8Array;
  envelopeSha: string;
  deliveredTo: string[];
}

interface MailboxEntry extends InboxItem {
  ref: string | null;
}

async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

function base64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (haystack[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

function capabilityOf(email: string): RecipientCapability {
  return (
    DIRECTORY[email] ?? {
      email,
      status: "unknown",
      profile: null,
      fingerprint: null,
      key_epoch: null,
      reason: "No HYBRID_PQC_V1 bundle in the key directory",
    }
  );
}

const HOLD_CODES: Record<string, string> = { revoked: "RECIPIENT_KEY_REVOKED", unknown: "RECIPIENT_NO_PQC_KEY", incompatible: "RECIPIENT_INCOMPATIBLE" };

export interface MockBridgeNetwork {
  clients: Record<BridgePersona, BridgeClient>;
  reset: () => void;
}

export function createMockBridgeNetwork(options: { latencyMs?: number } = {}): MockBridgeNetwork {
  const latency = options.latencyMs ?? 200;
  let messages = new Map<string, Stored>();
  let mailboxes = new Map<string, MailboxEntry[]>();
  let outboxes = new Map<BridgePersona, SendResult[]>();
  let idempotency = new Map<string, SendResult>();

  const delay = () => (latency > 0 ? new Promise((r) => setTimeout(r, latency)) : Promise.resolve());
  const mailbox = (email: string) => {
    if (!mailboxes.has(email)) mailboxes.set(email, []);
    return mailboxes.get(email)!;
  };

  const makeClient = (persona: BridgePersona): BridgeClient => {
    const me = PERSONA_EMAIL[persona];
    const status: BridgeStatus = {
      identity: me,
      endpoint_id: `endpoint-${persona}-synthetic`,
      profile: "HYBRID_PQC_V1",
      key_fingerprint: DIRECTORY[me].fingerprint!,
      key_epoch: DIRECTORY[me].key_epoch!,
      policy_version: 3,
      smtp_proxy: "up",
      imap_adapter: "up",
      lab_mode: true,
    };

    return {
      persona,
      baseUrl: `http://127.0.0.1:${PORT[persona]}`,
      synthetic: true,

      async status() {
        await delay();
        return { ...status };
      },

      async capability(email) {
        await delay();
        return { ...capabilityOf(email.toLowerCase()) };
      },

      async send(req: ComposeRequest, idempotencyKey: string) {
        await delay();
        const key = `${persona}:${idempotencyKey}`;
        const prior = idempotency.get(key);
        if (prior) return structuredClone(prior);

        const all = [...req.to, ...(req.cc ?? []), ...(req.bcc ?? [])].map((e) => e.toLowerCase());
        if (req.to.length === 0 || all.some((e) => !isEmail(e))) throw new BridgeError(422, "VALIDATION_ERROR", "Every recipient must be a valid email address");
        const attachments: StoredAttachment[] = [];
        let total = 0;
        for (const a of req.attachments) {
          const bytes = base64Bytes(a.content_base64);
          total += bytes.length;
          attachments.push({ attachment_id: crypto.randomUUID(), filename: a.filename, content_type: a.content_type || "application/octet-stream", size_bytes: bytes.length, sha256: await sha256(bytes), bytes });
        }
        if (total > MAX_ATTACHMENT_BYTES) throw new BridgeError(413, "ATTACHMENTS_TOO_LARGE", "Attachments exceed the 10 MiB lab limit");

        const plaintextSize = new TextEncoder().encode(req.subject + req.body_text).length + total;
        const envelope = randomBytes(ENVELOPE_OVERHEAD + plaintextSize);
        const messageId = crypto.randomUUID();
        const stored: Stored = {
          messageId, from: me, subject: req.subject, body: req.body_text, attachments,
          envelope, envelopeSha: await sha256(envelope), deliveredTo: [],
        };

        const recipients: SendResult["recipients"] = [];
        for (const email of [...new Set(all)]) {
          const cap = capabilityOf(email);
          if (cap.status !== "capable") {
            recipients.push({ email, state: "held", reason_code: HOLD_CODES[cap.status] ?? "RECIPIENT_INCOMPATIBLE" });
            continue;
          }
          recipients.push({ email, state: "submitted", reason_code: null });
          stored.deliveredTo.push(email);
          // Each recipient (including BCC) gets its own copy; no copy lists the other recipients.
          mailbox(email).unshift({
            message_id: crypto.randomUUID(), ref: messageId, from: me, subject: req.subject, received_at: new Date().toISOString(),
            state: "verified", profile: "HYBRID_PQC_V1", sender_fingerprint: DIRECTORY[me].fingerprint, reason_code: null, reason: null,
            attachment_count: attachments.length,
          });
        }
        messages.set(messageId, stored);

        const held = recipients.filter((r) => r.state === "held");
        const state: OutboundState = held.length > 0 ? "held" : "submitted";
        const firstHeld = held[0];
        const result: SendResult = {
          message_id: messageId,
          state,
          reason_code: firstHeld?.reason_code ?? null,
          reason: firstHeld
            ? `${held.map((h) => h.email).join(", ")} ${held.length === 1 ? "has" : "have"} no active HYBRID_PQC_V1 key; held, never sent as legacy.${stored.deliveredTo.length ? ` Delivered to ${stored.deliveredTo.join(", ")}.` : ""}`
            : null,
          profile: "HYBRID_PQC_V1",
          envelope_sha256: stored.deliveredTo.length ? stored.envelopeSha : null,
          submitted_at: new Date().toISOString(),
          // The sender sees its own BCC list; nobody else ever receives it.
          recipients,
        };
        if (!outboxes.has(persona)) outboxes.set(persona, []);
        outboxes.get(persona)!.unshift(result);
        idempotency.set(key, result);
        return structuredClone(result);
      },

      async outbox() {
        await delay();
        return structuredClone(outboxes.get(persona) ?? []);
      },

      async inbox() {
        await delay();
        return mailbox(me).map(({ ref: _ref, ...item }) => ({ ...item }));
      },

      async open(id) {
        await delay();
        const entry = mailbox(me).find((m) => m.message_id === id);
        if (!entry) throw new BridgeError(404, "MESSAGE_NOT_FOUND", "Message not found");
        if (entry.state !== "verified" || !entry.ref) throw new BridgeError(422, entry.reason_code ?? "VERIFICATION_FAILED", entry.reason ?? "Message failed verification");
        const stored = messages.get(entry.ref)!;
        const { ref: _ref, ...item } = entry;
        return {
          ...item,
          body_text: stored.body,
          attachments: stored.attachments.map(({ bytes: _b, ...meta }) => meta),
        };
      },

      async attachment(id, attachmentId) {
        await delay();
        const entry = mailbox(me).find((m) => m.message_id === id);
        if (!entry || entry.state !== "verified" || !entry.ref) throw new BridgeError(404, "MESSAGE_NOT_FOUND", "Message not found");
        const att = messages.get(entry.ref)?.attachments.find((a) => a.attachment_id === attachmentId);
        if (!att) throw new BridgeError(404, "ATTACHMENT_NOT_FOUND", "Attachment not found");
        return new Blob([att.bytes as BlobPart], { type: "application/octet-stream" });
      },

      async inject(id, kind) {
        await delay();
        const stored = messages.get(id);
        if (!stored || stored.deliveredTo.length === 0) throw new BridgeError(404, "MESSAGE_NOT_FOUND", "No delivered envelope with this id");
        const target = stored.deliveredTo[0];
        const injectedId = crypto.randomUUID();
        mailbox(target).unshift({
          message_id: injectedId,
          ref: null,
          from: stored.from,
          subject: null,
          received_at: new Date().toISOString(),
          state: "failed",
          profile: "HYBRID_PQC_V1",
          sender_fingerprint: null,
          reason_code: kind === "tamper" ? "SIGNATURE_INVALID" : "REPLAY_DETECTED",
          reason:
            kind === "tamper"
              ? "ML-DSA-65 signature check failed on the envelope (1 ciphertext byte altered in transit). Rejected before decryption; nothing was rendered."
              : "Envelope ID was already accepted. Duplicate rejected by the replay database before decryption.",
          attachment_count: 0,
        });
        return { injected_message_id: injectedId };
      },

      async relayEvidence(id) {
        await delay();
        const stored = messages.get(id);
        if (!stored || stored.deliveredTo.length === 0) throw new BridgeError(404, "MESSAGE_NOT_FOUND", "No relay copy for this message");
        const enc = new TextEncoder();
        const markers = [stored.subject, stored.body.slice(0, 32), ...stored.attachments.map((a) => a.filename)].filter((m) => m.length >= 4);
        const found = markers.some((m) => containsBytes(stored.envelope, enc.encode(m)));
        return {
          message_id: id,
          content_type: "application/x-cipheriq-envelope",
          relay_copy_sha256: stored.envelopeSha,
          size_bytes: stored.envelope.length,
          plaintext_found: found,
          checked_markers: markers.map((m) => (m.length > 24 ? `${m.slice(0, 24)}…` : m)),
          sample_hex: [...stored.envelope.subarray(0, 32)].map((b) => b.toString(16).padStart(2, "0")).join(" "),
        };
      },
    };
  };

  return {
    clients: { alice: makeClient("alice"), bob: makeClient("bob") },
    reset: () => {
      messages = new Map();
      mailboxes = new Map();
      outboxes = new Map();
      idempotency = new Map();
    },
  };
}
