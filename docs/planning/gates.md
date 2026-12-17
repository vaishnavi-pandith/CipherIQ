# Milestone acceptance gates and definition of done

| Gate | Must pass before claiming completion |
|---|---|
| G0 | one-command planned bootstrap implemented/tested, CI green, scoped auth, threat model reviewed, contracts/version matrix |
| G1 | repeatable isolated mail delivery and labelled PCAP manifest; no public targets or real credentials |
| G2 | known protocol/TLS scenarios correctly classified; unknown evidence visible; capture hash and deterministic rule versions |
| G3 | reviewed envelope specification and primitive/provider tests; trusted key enrollment; tamper/wrong key/replay/rotation tests |
| G4 | real body+attachment SMTP/IMAP round trip, required-PQC incompatible recipient held, no plaintext in server store/central logs, reliable retries |
| G5 | graph facts traceable, scoped queries, outbox reconciliation; vector baseline and ML held-out metrics documented |
| G6 | all six agents run; policy denies unsafe tools; approval hash and checkpoint replay tested; independent verification/failed path |
| G7 | all product routes use real API, WebSocket reconnect, graph explorer, report artifacts, access/empty/error states |
| G8 | R1 tracker verified, integration and security suite green, benchmarks and caveats, restore drill, reproducible demo, release manifest |
| G9 | each optional/conditional feature passes its own tracker acceptance; clear compatibility claims only |

Definition of done per requirement: implemented code reviewed, contract/unit/integration/negative tests appropriate to feature executed, results linked, docs/runbook updated, no critical unresolved risk, ownership assigned, status `Verified`. A failed/unknown observation is not success; accepted residual risks explicitly approved and documented. Do not close a requirement from UI mock or LLM text alone.

## Production readiness gate (separate from R1/R2)

Reviewed protocol and suitable production cryptography provider (not lab liboqs), independent security audit and remediation, operational threat model, privacy/legal authorization, key recovery and incident exercises, load/reliability evidence, supply-chain review, provider interoperability, signed releases and explicit approval. No sensitive real-world data until this gate passes. Formal compliance claims require appropriate independent assessment. There is no promise of production readiness within 16 weeks.
