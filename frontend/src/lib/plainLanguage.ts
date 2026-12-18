/**
 * Plain-language translations for technical cryptographic, risk, and verification terms.
 * Technical identifiers remain available in expandable Technical details blocks.
 */

export interface PlainExplanation {
  headline: string;
  summary: string;
  technicalLabel: string;
}

const RULE_EXPLANATIONS: Record<string, PlainExplanation> = {
  KEX_CLASSICAL: {
    headline: "Potential future exposure",
    summary:
      "This connection uses cryptography that may be vulnerable to a future quantum computer. Someone could potentially store encrypted traffic now and try to decrypt it later.",
    technicalLabel: "Harvest now, decrypt later (HNDL) · Classical key exchange",
  },
  MAIL_PLAINTEXT: {
    headline: "Email sent without encryption",
    summary:
      "Message commands were sent in clear text on the network, meaning any observer on the path could read traffic immediately without waiting for quantum computers.",
    technicalLabel: "MAIL_PLAINTEXT · Unencrypted SMTP/mail session",
  },
  TLS_DEPRECATED: {
    headline: "Outdated transport encryption",
    summary:
      "The mail server negotiated an old TLS version with known cryptographic weaknesses that attackers can break today.",
    technicalLabel: "TLS_DEPRECATED · Legacy TLS 1.0/1.1 or SSLv3",
  },
  TLS_WEAK_CIPHER: {
    headline: "Weak encryption cipher in use",
    summary:
      "The connection accepted an outdated encryption cipher that lacks modern authenticated protection.",
    technicalLabel: "TLS_WEAK_CIPHER · Non-AEAD or legacy cipher suite",
  },
  UPGRADE_MISSING: {
    headline: "Encryption upgrade did not happen",
    summary:
      "The mail connection never switched from plain text to encrypted TLS before sending traffic.",
    technicalLabel: "UPGRADE_MISSING · STARTTLS missing or not completed",
  },
  CERT_INVALID: {
    headline: "Untrusted mail server identity",
    summary:
      "The server presented a certificate that is expired, mismatched, or not trusted by a verified authority.",
    technicalLabel: "CERT_INVALID · X.509 trust or validity check failed",
  },
  KEX_NO_FS: {
    headline: "Past sessions stay exposed if a server key leaks",
    summary:
      "This connection lacks forward secrecy, so compromising one long-term server key could unlock previously recorded sessions.",
    technicalLabel: "KEX_NO_FS · Static key exchange without forward secrecy",
  },
  HYBRID_KEX_OBSERVED: {
    headline: "Quantum-resistant key exchange active",
    summary:
      "This connection pairs classical cryptography with post-quantum key exchange so stored traffic remains protected against future quantum attacks.",
    technicalLabel: "HYBRID_KEX_OBSERVED · Classical + ML-KEM hybrid group",
  },
  OBSERVABILITY_GAP: {
    headline: "Not enough evidence yet",
    summary:
      "Passive packet capture could not observe every field (for example, certificates encrypted inside TLS 1.3), so CipherIQ avoids guessing.",
    technicalLabel: "OBSERVABILITY_GAP · Missing passive handshake visibility",
  },
};

export function explainRule(ruleId: string): PlainExplanation {
  return (
    RULE_EXPLANATIONS[ruleId] ?? {
      headline: "Cryptographic finding observed",
      summary:
        "CipherIQ detected a condition in captured mail traffic that affects message confidentiality or server trust.",
      technicalLabel: ruleId,
    }
  );
}

export function explainVerificationStatus(
  status: string,
  missingReason?: string | null,
): { label: string; detail: string } {
  switch (status.toLowerCase()) {
    case "verified":
      return {
        label: "Verified",
        detail: "Independent evidence confirmed protection is active.",
      };
    case "partial":
      return {
        label: "Partially protected (transport open)",
        detail:
          missingReason ||
          "Message-level encryption works, while the mail server's classical transport finding remains open.",
      };
    case "failed":
      return {
        label: "Failed",
        detail:
          missingReason ||
          "Verification checks failed or rejected tampered/non-compliant protection.",
      };
    default:
      return {
        label: "Not enough evidence yet",
        detail:
          missingReason ||
          "Independent verification receipts or fresh transport observations have not been collected yet.",
      };
  }
}
