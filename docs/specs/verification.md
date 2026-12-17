# M11 — Independent verification and closed loop

Verify each action against explicit expected effects, not its own success flag or an LLM assertion. Snapshot before: capture/telemetry IDs, rule findings, policy/key versions, target, time and unknowns. After: recapture comparable session or authorized probe; for protected mail obtain sender and recipient trusted endpoint receipts, signature/AEAD verification and synthetic payload hash comparison. Passive TLS capture cannot ordinarily inspect encrypted MIME; do not claim packet-only E2E verification. A MIME marker alone is not proof of valid protection.

| Remediation | Independent checks |
|---|---|
| Endpoint PQC wrapping | Authenticated recipient capability; signed profile; successful verify/decrypt at recipient; wrong key/tamper rejected; relay sees no inner plaintext in controlled lab |
| TLS config upgrade | Fresh negotiated TLS/cipher/group evidence and certificate validation; verify compatibility and mail delivery |
| Key rotation/revocation | New key used for new sends, old/revoked key blocked as policy dictates, recovery tested |
| Legacy exception | Explicit policy record and expiry; classify residual exposure, no quantum-safe claim |

Compare dimensions separately; mark `verified`, `failed`, `partial`, `unknown` with reason and confidence; only resolve findings whose acceptance checks passed. Preserve historic findings and linked new evidence. Failed verification: escalate, bounded retry or approved rollback; do not erase evidence. Report before/after score coverage, test versions, artifact hashes, timestamps, actor and policy. Separate verifier service credentials from executor. Tests include forged action receipt, missing endpoint telemetry, stale capture, invalid signature, unchanged transport, and failed rollback.
