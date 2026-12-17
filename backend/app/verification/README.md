# Independent verification

`POST /api/v1/verification` accepts an `action_id` and returns a job. Poll
`GET /api/v1/jobs/{job_id}`; its `resource_id` is the verification result ID.
The result separates the endpoint action from observed transport and preserves
open findings. Re-run with a new idempotency key after new evidence arrives.
The action is never executed again by the verifier.

## Signed lab receipts

Provision `VERIFICATION_RECEIPT_PUBLIC_KEYS` as a JSON object in the verifier
process. Keys are authenticated endpoint/observer JWT subject strings. Values
contain `tenant_id`, `kind` (`sender`, `recipient`, or `observer`), and
`public_key` (an Ed25519 public key in PEM format), and `target_asset_ids`
(the assets the signer is authorized to attest). Provision these trust
anchors out of band. The observer must be independent of the endpoints.
There is no default trusted signer.

Each configured signer submits an EdDSA JWS to
`POST /api/v1/verification/receipts` as `{"token": "..."}`, authenticated as
an endpoint with a matching subject. Claims are defined by `ReceiptClaims` in
`receipts.py`. The sender, recipient and observer must sign matching action,
message, synthetic payload hash, profile, and policy version. The recipient
attests capability and authenticated open. The observer attests that, for the
same synthetic message, a controlled lab rejected tampering and a wrong key and
observed ciphertext at the relay. These are claims by the provisioned observer;
the verifier does not itself inspect the relay or execute endpoint tests.
Receipts expire in at most ten minutes and contain no message body or private
key. Keep production email and its payload hashes out of this lab workflow.

The current endpoint client does not yet create these receipts. Until an
independent observer and both endpoints are provisioned and emit them, the
message result remains `unknown`. Signed receipt verification does not prove
that the endpoint or observer is honest. Fresh capture observations are
separate and cannot establish message-level encryption. A classical negotiated
group remains a transport failure even when endpoint protection verifies.
