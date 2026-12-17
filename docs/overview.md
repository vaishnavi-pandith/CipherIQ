# Product overview

## Problem

Email transport commonly uses TLS, while long-lived messages may rely on classical key establishment and signatures. Future cryptographically relevant quantum computers threaten RSA/ECC assumptions. An adversary could record traffic now for future decryption (HNDL). Existing transport monitoring and application encryption often operate separately; operators need inventory, prioritization, compatibility-aware migration and evidence that protection worked.

## Solution

CipherIQ combines the SecureMailScope-style passive email cryptographic audit with endpoint-level post-quantum protection and an agentic control plane. The closed loop is **discover → assess → plan → authorize → protect → verify → report**. Application encryption protects message contents across intermediaries; it does not repair transport TLS. Where supported, an independently approved transport upgrade is another remediation path. GraphRAG connects observed dependencies to authoritative standards, threats and compatible mitigations.

## Users and outcomes

| Persona | Outcome |
|---|---|
| SOC analyst | Upload a capture, inspect sessions, validate findings and evidence |
| Security administrator | Set encryption and scan policy, approve/rollback migrations, inspect keys |
| IT/mail operator | Integrate SMTP/IMAP endpoints and supported providers, maintain service |
| Auditor | Trace claims to observations and versioned standards, export reports |
| Sender/recipient | Exchange protected mail using enrolled identities and trusted endpoints |

## R1 scope (complete research-grade release)

- SMTP, IMAP and POP3 traffic audit (plaintext, implicit TLS, STARTTLS variants); PCAP and live authorized capture, active probes and endpoint telemetry.
- Deterministic rule engine, cryptographic inventory, HNDL and separate transport/message/identity/key-management posture; ML anomaly detection and migration roadmap.
- Hybrid ML-KEM-768/X25519, AES-256-GCM, ML-DSA-65; trusted public-key directory, revocation/rotation, endpoint MIME wrapper, SMTP submission proxy and receiving IMAP adapter. Full IMAP transparency is a staged compatibility target, not assumed.
- Six LangGraph agents, hybrid Neo4j GraphRAG, security and infrastructure graphs, policy/approval gateway, standards/threat intelligence, independent verification, audit reporting.
- React operations UI, secure mail UI/endpoint client, data persistence, Docker Compose cyber range, CI, observability, tests, reproducible demo and evaluation.

## Conditional extensions retained from original idea

R1 must test Gmail/Outlook interoperability using authorized test accounts if available; provider auth and support are explicit gates, not guaranteed universal compatibility. POP3 is audited, not actively proxied in baseline. Full protocol-transparent IMAP, simulated ETSI QKD modes (OTP and QKD-aided AES), optional hybrid TLS lab integration, optional additional signatures (SLH-DSA), S/MIME/OpenPGP interoperability and Kubernetes are separately gated R2 workstreams. The optional modes are retained in the tracker, not silently dropped. Do not claim native interoperability until tested. HTTPS/VPN/SSH/API/cloud expansion is future product scope.

## Non-goals and limits

No quantum computer/QKD hardware required; simulated QKD is not real quantum key distribution. No breaking RSA or proving resistance to all future attacks. No stealth interception, arbitrary target scanning, automated production changes or replacement of Gmail/Outlook. No claim of formal compliance certification, guaranteed non-repudiation, protection against compromised endpoints, complete metadata hiding or application-layer forward secrecy with static recipient keys. Production sensitive-data use is explicitly out of scope until reviewed provider, protocol and deployment audits pass. The SIH problem ID/issuer attribution is from the supplied proposal, not independently verified here.

## Success

A real controlled email round trip preserves body and attachments; wrong keys, tampering, untrusted/revoked identity and replay are rejected. The platform finds observed classical-only exposure, generates evidence-backed plans, blocks unauthorized actions, independently verifies successful changes, and retains an auditable before/after view with unknowns. See [gates](planning/gates.md).
