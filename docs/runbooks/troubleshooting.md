# Troubleshooting

Use correlation ID, job ID and service health; inspect redacted logs only. Commands must match actual implementation (this is planning documentation).

| Symptom | Diagnose | Safe next step |
|---|---|---|
| Capture parse empty | magic/type, truncation, capture scope, TShark version, stream gaps | rerun on known fixture; report unknown instead of fake fields |
| TLS certificate missing | TLS version and visibility | use authorized active probe or endpoint telemetry |
| PQC module import fails | native lib/ABI, provider enabled algorithms, pinned versions | rebuild reviewed image; never substitute unapproved algorithm |
| Message held | capability, directory trust, expiry, local policy | enroll/rotate recipient or approved exception; no silent fallback |
| Signature/AEAD failure | key ID, envelope version, corruption, canonical encoding | quarantine, compare synthetic test vectors; never release plaintext |
| Mail retry ambiguity | upstream response and queue receipt | reconcile delivery before retry; no blind duplicate sends |
| Graph result stale | outbox lag, projector failures, revision | replay/reconcile; block mutations relying on stale evidence |
| Agent awaiting approval | exact plan hash, approver role, expiry | approve/deny in UI; expired plan regenerated |
| Agent loop or timeout | tool budget, checkpoint, worker error | cancel/escalate; preserve event record |
| WebSocket missed events | authorization, sequence cursor, reconnect | replay via REST, deduplicate |
| PDF render fails | size, fonts, sanitized template, renderer dependencies | retry bounded job, retain JSON; no remote URL fetch |

Escalate unresolved security failures using [incident response](incident-response.md). Do not disable auth, certificate validation or integrity checks to make a demo work.
