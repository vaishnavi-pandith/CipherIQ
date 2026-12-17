# M01/M02 — Network forensics and cryptographic auditor

## Inputs and pipeline

Accept `.pcap`/`.pcapng` captures, authorized live capture jobs and endpoint telemetry. Verify magic/type, max upload size (initial lab limit 100 MiB configurable), hash bytes, store original in protected object storage. Queue sandboxed parse with time/memory limits; preserve capture filter and interface metadata. Do not execute packet content. Use TShark structured output and PyShark where useful; Scapy for controlled fixtures. Reconstruct bidirectional TCP sessions, handle out-of-order segments, retransmissions, truncation and stream gaps; mark incomplete sessions explicitly. Deduplicate by capture and stream ID, not only 5-tuple.

Detect SMTP submission/relay, IMAP, POP3 including STARTTLS/STLS and implicit TLS. Use protocol evidence rather than port alone. Parse visible ClientHello/ServerHello, offered vs negotiated TLS versions, cipher suites, supported/key-share groups, handshake outcome and observable downgrade signals. Distinguish TLS 1.3 ciphers from key agreement and authentication; a modern cipher suite alone says nothing about PQC. Record certificate evidence only when visible or supplied by trusted endpoint/authorized active probe. Encrypted application payloads and most TLS 1.3 certificate data are unavailable passively; no fabricated visibility. Active probes limited to registered/authorized scope and allowlisted tools; validate addresses, DNS resolution and redirects, prevent SSRF. No unauthorized interception.

## Findings and rule catalog

| Rule key | Condition | Evidence / status |
|---|---|---|
| TLS_DEPRECATED | Negotiated version prohibited by versioned policy | ServerHello / probe |
| TLS_WEAK_CIPHER | Negotiated suite disallowed | Observed negotiation |
| MAIL_PLAINTEXT | Unencrypted content or connection contrary to policy | Packet metadata, redact content |
| UPGRADE_MISSING | Expected STARTTLS/STLS not observed or failed | Transcript + policy; suspected downgrade only with baseline |
| CERT_INVALID | Expired, invalid chain/hostname or untrusted certificate | Authorized validation / endpoint |
| KEX_NO_FS | Observed negotiation lacks forward secrecy | Version-specific key exchange evidence |
| KEX_CLASSICAL | Classical-only negotiated public-key establishment | Selected group or handshake; HNDL depends on lifetime and message protection |
| HYBRID_KEX_OBSERVED | Recognized negotiated hybrid group | Registry/profile version; not blanket quantum-safe verdict |
| OBSERVABILITY_GAP | Encrypted/truncated/missing fields | Unknown; never infer secure |

Persist `SessionObservation` with capture hash, packet numbers/time interval, source/destination asset, observed protocol, TLS version, negotiated group, cipher, visibility and confidence. Finding links rule version, severity, observations and recommendation IDs. Active probe results are time-stamped separate evidence, not retroactive proof about historical sessions. Use IANA/standards registry mapping and version it. Provide filters, timeline, PCAP evidence locator and JSON export. Never expose raw mail plaintext through UI by default.

Acceptance: labelled captures for each case, regression against TShark/manual reference, missing encrypted fields reported unknown, same capture idempotent, authorization and malformed upload tests pass. See [test plan](../testing/test-plan.md).
