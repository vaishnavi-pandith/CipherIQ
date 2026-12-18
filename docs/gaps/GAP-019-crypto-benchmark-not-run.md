# GAP-019: The crypto and mail overhead benchmark has not been run

- **Status:** Resolved (Sprint 4 benchmark run, 2026-12-18)
- **Severity:** High (QA-02 is only half evidenced) — cleared
- **Owner:** Dev 1 (script), Dev 2 (executed in `endpoint-alice` container)
- **Found:** 2026-12-18, Sprint 3
- **Blocks:** `QA-02` crypto half; overhead numbers on the Eval 3 slides

## Context
`endpoint/benchmarks/bench_crypto_mail.py` covers 1 KiB, 1 MiB and 10 MiB synthetic attachments. For each size it measures:
- `protect_mime` and `verify_and_open` latency
- the ML-KEM-768, AES-256-GCM and ML-DSA-65 primitives
- size overhead and peak memory
- a classical X25519, AES-GCM and Ed25519 baseline

It needs liboqs, which exists only in the endpoint image, so it has not been run. **No overhead figure has been published anywhere, and none may be quoted until `tests/benchmarks/results/crypto_mail.json` exists.**

## Related change
The old 15 MiB envelope cap and the default Postfix size limit rejected a 10 MiB attachment, because the envelope is base64 inside base64 MIME, about 25.6 MB on the wire. The caps were raised:
- the envelope cap to 24 MiB
- `message_size_limit` to 32 MiB

The reviewer should confirm that the endpoint's own size checks still reject anything larger.

## Proposed fix
Run the command in [tests/benchmarks/README.md](../../tests/benchmarks/README.md#crypto-and-mail-overhead) and commit the JSON.

## Acceptance
`tests/benchmarks/results/crypto_mail.json` is generated inside `endpoint-alice` (`liboqs 0.12.0`, `cryptography 44.0.0`, Python `3.11.18`), with full environment metadata and p50/p95 figures for `1KiB`, `1MiB`, and `10MiB`. All three sizes completed with `roundtrip_intact: true` and `wire_fits_postfix: true`.
