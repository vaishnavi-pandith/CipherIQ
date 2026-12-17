# Local endpoint mail bridge — contract v0 (proposed)

**Status:** proposed by Dev 3 for Sprint 2. The console's `/mail` page is built against it, and the TypeScript mirror is `frontend/src/types/bridge.ts`. **Dev 1 implements it** in `endpoint/` (the local HTTP bridge on `:8101` and `:8102`). Change this file and the TS types together, in the same PR.

## Why a bridge, and what it must never do

- **Decision:** open question O3 is resolved as follows. The browser talks **directly** to each user's local endpoint on loopback: Alice on `127.0.0.1:8101`, Bob on `127.0.0.1:8102`.
- **The central FastAPI never sees plaintext, keys or decrypted attachments.** It receives only the metadata receipts sent to `POST /api/v1/endpoint/telemetry`.
- **The bridge must never:**
  - listen on a non-loopback interface;
  - return private keys or key material;
  - forward plaintext to the central API;
  - render or return HTML. Bodies are `text/plain` only.
- **The console refuses non-loopback bridge URLs** (`assertLoopbackUrl` in `frontend/src/lib/mailBridge.ts`).

## Origin, session and CSRF model

1. **CORS:** the bridge allowlists exactly the console origins: `http://127.0.0.1:5173` (dev) and `http://127.0.0.1:4173` (preview), plus any value set in `BRIDGE_ALLOWED_ORIGINS`. Any other `Origin` gets **403** with no CORS headers.
2. **Session:** `POST /bridge/v1/session` (Origin checked) returns `{session_token, expires_at}`. The token is random (≥128 bits), lasts at most 30 minutes, and is held **in browser memory only**.
3. **Every other route** requires the header `X-CipherIQ-Bridge-Session: <token>`. A custom header forces a CORS preflight, and no cookies are used, so a cross-site form post cannot reach the bridge (CSRF). A missing or expired token returns **401** `BRIDGE_SESSION_INVALID`, and the console re-opens a session once.
4. **Errors** use the central envelope `{"error":{"code","message","request_id","retryable"}}`. Error messages never contain plaintext.

## Routes (base `http://127.0.0.1:810x/bridge/v1`)

| Verb and path | Request | Response |
|---|---|---|
| `POST /session` | — | `{session_token, expires_at}` |
| `GET /status` | — | `BridgeStatus` |
| `GET /recipients/{email}` | — | `RecipientCapability` (resolved via central `GET /keys/{identity}` plus local trust/revocation) |
| `POST /messages` | `ComposeRequest` + `Idempotency-Key` header | `SendResult` (same key and same body → same result) |
| `GET /outbox` | — | `{items: SendResult[]}`, newest first |
| `GET /inbox` | — | `{items: InboxItem[]}`, newest first |
| `GET /messages/{message_id}` | — | `MessageView` **only if verified**; a failed or quarantined message returns **422** with its `reason_code` and **no body** |
| `GET /messages/{message_id}/attachments/{attachment_id}` | — | raw bytes, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` |
| `POST /lab/inject` *(only if `lab_mode`)* | `{message_id, kind: "tamper" \| "replay"}` | `{injected_message_id}`. Re-delivers the stored envelope to the recipient's mailbox, either with one ciphertext byte flipped (**S08 tamper**) or unchanged (**S08 replay**) |
| `GET /lab/relay-evidence/{message_id}` *(only if `lab_mode`)* | — | `RelayEvidence`: what Postfix/Dovecot actually stored for this message |

### Types

```ts
BridgeStatus        { identity, endpoint_id, profile, key_fingerprint, key_epoch, policy_version|null,
                      smtp_proxy: "up"|"down", imap_adapter: "up"|"down", lab_mode: boolean }
RecipientCapability { email, status: "capable"|"revoked"|"unknown"|"incompatible",
                      profile|null, fingerprint|null, key_epoch|null, reason|null }
ComposeRequest      { to: string[], cc?: string[], bcc?: string[], subject, body_text,
                      classification: "confidential"|"internal",
                      attachments: { filename, content_type, content_base64 }[] }   // lab cap 10 MiB total
SendResult          { message_id, state: "queued"|"protected"|"submitted"|"held"|"failed",
                      reason_code|null, reason|null, profile|null, envelope_sha256|null, submitted_at,
                      recipients: { email, state, reason_code|null }[] }
InboxItem           { message_id, from, subject|null, received_at,
                      state: "verified"|"failed"|"legacy"|"quarantined",
                      profile|null, sender_fingerprint|null, reason_code|null, reason|null, attachment_count }
MessageView         InboxItem & { body_text,
                      attachments: { attachment_id, filename, content_type, size_bytes, sha256 }[] }
RelayEvidence       { message_id, content_type, relay_copy_sha256, size_bytes,
                      plaintext_found: boolean, checked_markers: string[], sample_hex }
```

### Required behaviour (it is tested from the console)

- **Fail closed (S09):** with `classification: confidential`, any recipient whose status is `revoked`, `unknown` or `incompatible` is **held**, with a `reason_code` such as `RECIPIENT_KEY_REVOKED` or `RECIPIENT_NO_PQC_KEY`. There is never a silent legacy send. Capable recipients are still delivered (split per recipient). `state` is `held` if any recipient is held.
- **BCC (S11):** each BCC recipient gets a separately protected copy. BCC addresses never appear in any other recipient's protected content or in `recipients[]` of a result returned to another persona.
- **Tamper and replay (S08):** verification happens **before** decryption. A signature failure gives `state: failed` with `SIGNATURE_INVALID`. A seen envelope ID gives `REPLAY_DETECTED`. A wrong key gives `DECRYPT_FAILED`. `subject` stays `null` because nothing was decrypted.
- **Relay evidence:** `plaintext_found` must be computed by searching the stored relay copy for the subject, the body and the attachment names (`checked_markers`). It must not be asserted without that search.
- **Telemetry:** after each send or receive, the bridge posts a metadata-only receipt to central `/endpoint/telemetry` (message ID, profile, result, policy version, endpoint ID).

## Console configuration

`VITE_BRIDGE_ALICE_URL` (default `http://127.0.0.1:8101`) and `VITE_BRIDGE_BOB_URL` (default `http://127.0.0.1:8102`). In mock mode, the console uses an in-browser synthetic bridge (`frontend/src/mocks/mailBridge.ts`) that performs **no cryptography** and is labelled synthetic on screen.
