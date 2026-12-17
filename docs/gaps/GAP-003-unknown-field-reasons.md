# GAP-003: No per-field reason for unknown `tls_fields` values

- **Status:** Open
- **Severity:** High (evidence quality; "no fake green" invariant)
- **Owner:** Dev 1 (parser output); Dev 3 (UI rendering)
- **Found:** 2026-12-17, Sprint 1 Block A
- **Blocks:** quality of `UI-01` and the Eval 1 step 2 explanation

## Context
`SessionDetail.tls_fields` is a free-form `dict[str, Any]`. The console renders `null` or missing values as **Unknown** through `UnknownField`, but the contract has nowhere to say *why* a field is unknown. For example: "TLS 1.3 encrypts the certificate", "capture truncated", or "not applicable: no TLS". Today the UI falls back to a generic reason.

`FindingResponse.unknown_reason` exists, but only at finding level. `DimensionScore.unknown_fields` lists names without reasons.

## Impact
Judges and analysts see "Unknown" without a specific explanation. "Not applicable" (e.g. no TLS on a plaintext session) can't be told apart from "not observable", which risks misreading posture.

## Proposed fix
Additive field on `SessionDetail`:
```json
"unknown_fields": { "certificate_chain_valid": "TLS 1.3 encrypts the server certificate; not passively observable" },
"not_applicable_fields": ["cipher_suite"]
```
Alternatively, document a convention inside `tls_fields` (`"_unknown_reasons": {...}`), but a typed field is preferred. Agree on the canonical field names (`tls_version`, `negotiated_group`, `cipher_suite`, `key_exchange_class`, `forward_secrecy`, `certificate_subject`, `certificate_chain_valid`, `starttls_offered`, `starttls_completed`). The mock fixtures already use these names.

## Acceptance
- The parser emits reasons for every null field on `S01`–`S05`.
- `/forensics` shows the specific reason, and "Not applicable" renders as a distinct state.
- The contract is re-exported, and the mock fixtures are updated.
