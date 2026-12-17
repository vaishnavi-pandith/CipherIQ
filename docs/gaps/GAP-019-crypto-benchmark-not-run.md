# GAP-019: The crypto and mail overhead benchmark has not been run

- **Status:** Open
- **Severity:** High (QA-02 is only half evidenced)
- **Owner:** Dev 1 (run), Dev 2 (review)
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
`crypto_mail.json` is committed, with its environment block (CPU, liboqs and OpenSSL versions) and the p50 and p95 figures for all three sizes. The 10 MiB case completes without a size error.
