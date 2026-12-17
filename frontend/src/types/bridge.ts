/** TypeScript mirror of contracts/endpoint-bridge.md (local endpoint mail bridge, contract v0). */

export type BridgePersona = "alice" | "bob";

export interface BridgeStatus {
  identity: string;
  endpoint_id: string;
  profile: string;
  key_fingerprint: string;
  key_epoch: number;
  policy_version: number | null;
  smtp_proxy: "up" | "down";
  imap_adapter: "up" | "down";
  lab_mode: boolean;
}

export interface BridgeSession {
  session_token: string;
  expires_at: string;
}

export type CapabilityStatus = "capable" | "revoked" | "unknown" | "incompatible";

export interface RecipientCapability {
  email: string;
  status: CapabilityStatus;
  profile: string | null;
  fingerprint: string | null;
  key_epoch: number | null;
  reason: string | null;
}

export interface ComposeAttachment {
  filename: string;
  content_type: string;
  content_base64: string;
}

export interface ComposeRequest {
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  body_text: string;
  classification: "confidential" | "internal";
  attachments: ComposeAttachment[];
}

export type OutboundState = "queued" | "protected" | "submitted" | "held" | "failed";

export interface SendResult {
  message_id: string;
  state: OutboundState;
  reason_code: string | null;
  reason: string | null;
  profile: string | null;
  envelope_sha256: string | null;
  submitted_at: string;
  recipients: { email: string; state: OutboundState; reason_code: string | null }[];
}

export type InboundState = "verified" | "failed" | "legacy" | "quarantined";

export interface InboxItem {
  message_id: string;
  from: string;
  subject: string | null;
  received_at: string;
  state: InboundState;
  profile: string | null;
  sender_fingerprint: string | null;
  reason_code: string | null;
  reason: string | null;
  attachment_count: number;
}

export interface AttachmentMeta {
  attachment_id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
}

export interface MessageView extends InboxItem {
  body_text: string;
  attachments: AttachmentMeta[];
}

export interface RelayEvidence {
  message_id: string;
  content_type: string;
  relay_copy_sha256: string;
  size_bytes: number;
  plaintext_found: boolean;
  checked_markers: string[];
  sample_hex: string;
}

export type InjectKind = "tamper" | "replay";
