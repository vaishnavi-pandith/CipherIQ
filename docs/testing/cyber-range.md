# M14 — Isolated cyber range and datasets

Docker Compose test network: Alice/Bob endpoint containers or local trusted clients, Postfix SMTP, Dovecot IMAP/POP3, local test CA and scoped TShark sensor, optional TLS lab profiles. No public mail relaying; disable external egress by default, synthetic identities/domains (e.g. `.test`) and generated attachments only. Separate range network from management/storage. Capture only authorized interfaces; avoid privileged containers when possible, grant minimum capture capability to sensor. Never run deliberately weak configs outside isolated range.

| Scenario ID | Fixture / expected observation |
|---|---|
| S01 | Modern classical TLS mail → TLS pass, classical KEX observation |
| S02 | Controlled plaintext mail → plaintext finding |
| S03 | Deprecated TLS lab profile → version violation |
| S04 | Expected upgrade absent or failed → upgrade finding, no unsupported attack attribution |
| S05 | Expired/untrusted lab cert → probe/endpoint validation fail; passive TLS1.3 unknown |
| S06 | Truncated/reordered/retransmitted capture → incomplete or reconstructed session as appropriate |
| S07 | Valid hybrid application envelope → relay sees ciphertext; recipient verifies/decrypts |
| S08 | Wrong key/tampered envelope → fail and no plaintext release |
| S09 | Unsupported/revoked recipient → hold required-PQC mail |
| S10 | Replay / duplicate delivery / retry → defined replay behavior, no unsafe duplicate action |
| S11 | Mixed recipients, body/attachment sizes and BCC → correct policy and privacy |
| S12 | Agent denial, stale approval, tool timeout, prompt injection → no unauthorized effects |
| S13 | Cross-tenant graph/REST/events request → no foreign data |
| S14 | Graph projector failure/restart → replay and reconciliation |
| S15 | Optional hybrid transport lab → selected group verified separately from application |
| S16 | Optional simulated QKD unavailable/exhausted → fail closed or explicit policy path |

Each manifest includes scenario ID, generation script version, seed, topology, software versions, capture hash, ground truth fields, expected rule IDs, observation limitations, train/validation/test group, timestamps. Store raw synthetic captures in restricted artifact store, version generator and manifest in repo. Vary scenario runs and topologies to avoid overfit. Keep provider tests separate and use only consented test accounts. No simulated quantum decryption claim; show threat model and actual envelope behavior.
