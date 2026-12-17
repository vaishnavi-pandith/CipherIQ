# Incident response

For suspected key compromise, policy bypass, tenant leak, prompt injection, evidence corruption or mail outage: assign incident lead, timestamp and scope; protect people/data and preserve evidence. Restrict access to incident records. No unauthorized collection or external notification without policy.

| Scenario | Immediate containment | Recovery and verification |
|---|---|---|
| Key compromise | revoke public identity/key, hold required mail, isolate affected endpoint | enroll replacement through trusted process; assess historical exposure; verify revoked key blocked |
| Unauthorized action | disable executor capability, invalidate approvals, preserve action ledger | review scope/policy, approved rollback if reversible, rerun denial tests |
| Prompt injection / data leak | pause agent runs and model egress, isolate affected retrieval source | review redacted logs, revoke exposed service credentials, patch gateway and regression test |
| Graph inconsistency | suspend graph-dependent actions, mark context stale | replay outbox/rebuild, compare SQL, revalidate plans |
| Evidence tamper | quarantine object/manifest, preserve hashes and access logs | restore verified copy, re-run verifier, mark affected reports invalid |
| Mail outage | hold required protection, disable unsafe retry loops | recover provider/keys, reconcile ambiguous submissions, resume approved queue |

Record severity, discovery, impacted resources, decisions, approvals, evidence hashes, containment, root cause, corrective tests, owner and closure approval. Notify relevant organizational security/privacy contacts as required; obligations depend on deployment. Never claim previously captured messages become secure after key rotation. Resume only after independent verification and stakeholder approval. Postmortem template in meetings notes.
