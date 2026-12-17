/** Rule catalogue text from docs/specs/forensics.md (display only; the backend owns rule logic and versions). */
export const RULE_CATALOG: Record<string, { condition: string; evidence: string }> = {
  TLS_DEPRECATED: { condition: "Negotiated version prohibited by versioned policy", evidence: "ServerHello / probe" },
  TLS_WEAK_CIPHER: { condition: "Negotiated suite disallowed", evidence: "Observed negotiation" },
  MAIL_PLAINTEXT: { condition: "Unencrypted content or connection contrary to policy", evidence: "Packet metadata, content redacted" },
  UPGRADE_MISSING: { condition: "Expected STARTTLS/STLS not observed or failed", evidence: "Transcript + policy; suspected downgrade only with a baseline" },
  CERT_INVALID: { condition: "Expired, invalid chain/hostname or untrusted certificate", evidence: "Authorized validation / endpoint" },
  KEX_NO_FS: { condition: "Observed negotiation lacks forward secrecy", evidence: "Version-specific key exchange evidence" },
  KEX_CLASSICAL: { condition: "Classical-only negotiated public-key establishment", evidence: "Selected group or handshake; HNDL depends on lifetime and message protection" },
  HYBRID_KEX_OBSERVED: { condition: "Recognized negotiated hybrid group", evidence: "Registry/profile version; not a blanket quantum-safe verdict" },
  OBSERVABILITY_GAP: { condition: "Encrypted, truncated or missing fields", evidence: "Unknown; never inferred secure" },
};
