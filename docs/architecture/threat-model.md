# Threat model and security invariants

## Assets and trust boundaries

Protect private keys, plaintext MIME, recipient identity bindings, credentials, policy/approval integrity, audit logs, tenant data, graph provenance and availability. Adversaries may record traffic, tamper with relays, substitute public keys, replay envelopes, submit malicious captures or documents, inject instructions into email/knowledge, abuse privileged accounts or access other tenants. Assume trusted sender/recipient endpoints for E2E claims; compromised endpoint or malicious authorized recipient is not solved by PQC.

| Threat | Required controls | Negative evidence |
|---|---|---|
| HNDL / classical-only KEX | Reviewed hybrid content profile; independently assess transport | PQC envelope verified but transport flag stays open |
| MITM / STARTTLS fallback | Enforce TLS and certificate validation per configured policy; don't infer attack without baseline | Missing upgrade is insecure or suspected, not proof of adversary |
| Key substitution | Authenticated enrollment, proof of possession, pinned trust anchors, authenticated directory lookup and rotation | Reject substituted, expired or revoked identity |
| Replay / tamper / downgrade | Canonical signed envelope, AEAD, durable replay state, profile allowlist, fail closed | Reject changed bytes, repeated IDs, unsupported profile |
| Prompt injection | No direct plaintext to model; untrusted retrieval data; typed read-only tools, policy gate | Malicious text cannot invoke writes or leak secrets |
| Unauthorized automation | RBAC, scoped approvals, plan hash/expiry, execution-time revalidation, idempotency | Denied or modified plan executes nothing |
| Tenant leakage | Scope from authenticated identity, enforce on queries/storage/events/graph paths and caches | Cross-tenant IDs/queries return no data |
| Malicious files / parser exploits | Sandboxed parsing, bounded sizes/time, no arbitrary paths or shell, validate content | Invalid/oversize input safely rejected |
| Supply chain | Pin builds, scan deps/images, signed release artifacts, review crypto dependencies | CI flags unsafe changes |
| Availability | Quotas, timeout, queue backpressure, bounded retries, failure/hold state | No silent mail loss or fallback on outage |
| Evidence forgery | Hash original objects, immutable references, append-only audit permissions, restricted verifier | Changed evidence hash fails verification |

## Invariants

1. LLM is not a cryptographic implementation or policy enforcement authority; no raw private key, mail plaintext, auth tokens or decrypted payload in LLM context or central logs.
2. Every scan has authorized scope; every mutation has exact approved policy and idempotent execution record. Never let the graph or agent expand authority.
3. Transport, content confidentiality, identity, integrity and key management are separate; unknown is not verified secure. Scores never suppress critical findings.
4. Only endpoint decryption on trusted devices qualifies as E2E. Ordinary mail headers/traffic metadata remain observable. Static-recipient encryption does not imply forward secrecy.
5. Prototype provider and simulated QKD only protect synthetic lab data. Production requires a reviewed provider/protocol, security assessment and operational privacy/legal review.

## Privacy and retention

Default metadata-only processing; raw captures may contain secrets, so store encrypted and access-controlled, never send them to external model. Strip payload and identifiers not needed for agent task. Set tenant-configurable capture/report retention and auditable deletion; retain minimal security logs according to approved policy. External advisory fetches cannot include private tenant identifiers. Define consent, legal authority and data residency before any real-world pilot. Record residual risks (traffic analysis, endpoint compromise, archival copies, lack of proven interoperability) in release notes.
