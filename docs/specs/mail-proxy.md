# M07 — Secure email proxy and endpoint client

## Outbound

Local SMTP submission listener (example loopback port 1025, configurable) authenticates/limits local client, accepts MIME, resolves recipient capability, evaluates policy and invokes local crypto engine. Relay using standard SMTP with validated TLS and provider credentials held at endpoint. Preserve standards-compliant envelope routing and delivery status. For mixed recipients, split according to approved profile and recipient privacy rules; never expose BCC in protected content to other recipients. Required PQC + incompatible/untrusted recipient → hold/reject with explicit reason, no silent downgrade. Legacy sends only under explicitly permitted policy and visible classification. Durable queue state (queued/protected/submitted/failed/held) and idempotent retry strategy; handle ambiguous upstream acceptance without pretending exactly-once SMTP delivery. Store only necessary encrypted local queue material.

## Inbound

Receiving IMAP adapter retrieves protected MIME, verifies trusted sender/profile and replay state, decrypts locally and renders body/attachments via safe local interface. imaplib is a client, not a transparent server; full local IMAP proxy (example port 1143) requires implementing protocol semantics, UID/UIDVALIDITY, flags, folders, literals and sync, separately tracked. Ordinary mail clearly labelled legacy. Tampered or unverifiable messages quarantined or shown as failed without unsafe rendering. No remote HTML resources by default; sandbox/sanitize attachments and HTML.

## Providers

R1 controlled Postfix/Dovecot integration required. Authorized Gmail and Outlook test accounts: verify supported auth flow, SMTP/IMAP permissions, attachment/media handling, quotas, provider policy and actual round trip. Do not assume provider web UI can decrypt custom MIME or support native PQC; counterpart endpoint required. No mail-server replacement. Hybrid TLS, native S/MIME/OpenPGP compatibility separate transport/interop projects, not implied by custom envelope.

## Control plane

Endpoint registers authenticated identity, pulls signed/scoped policy versions, reports metadata (message ID, profile, result, timestamp, policy version, endpoint ID) and supports approved action receipt. Never reports plaintext or keys. Policy cache/fail-closed behavior explicit, local key custody separate. UI secure mail compose/read via trusted local endpoint adapter, not central FastAPI forwarding plaintext. Browser-to-local bridge must authenticate origin/session and prevent CSRF; alternatively local desktop/client integration (open decision).
