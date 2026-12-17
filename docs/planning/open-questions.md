# Open decisions and blockers

These are explicit unknowns, not tasks already completed. Review at kickoff; record resolution in ADR/issue and update specs.

| ID | Question / decision needed | Blocks | Suggested owner |
|---|---|---|---|
| O1 | Exact reviewed hybrid message construction, canonical wire format, KDF/signature binding and independent vectors; choose reviewer | G3 hybrid implementation sign-off | crypto |
| O2 | Provider choice for production beyond liboqs and validation criteria | production only | crypto/security |
| O3 | Local secure mail UI/desktop bridge and full IMAP transparency scope, origin/auth model | G4 UI integration; R2 transparent proxy | frontend/crypto |
| O4 | Enrollment authority, proof of possession, trust anchors, cross-tenant recipient sharing and recovery rules | G3/G4 | crypto/backend |
| O5 | Gmail/Outlook authorized test accounts, supported auth/protocol features and quotas | provider compatibility | mail |
| O6 | Exact team size, dates, budget, model provider and data retention policy | scheduling / AI | lead |
| O7 | Neo4j edition/deployment, vector index/filter behavior, object store licensing/support, version lock matrix | G0/G5 | backend |
| O8 | Data lifetime classification, severity weights and lab metric thresholds | G2/G5 evaluation | security |
| O9 | QKD simulation fidelity/ETSI version, whether both optional tiers are in final delivery | G9 | crypto |
| O10 | Hybrid TLS availability in chosen mail clients/servers; selected group registry and authentication limitations | G9 | network |
| O11 | Original SIH PID-26159 official statement/requirements and Avishkaar judging criteria | competition alignment claim | lead |
| O12 | Actual deployment target, host resources, domain/TLS, backups, retention, access and SLOs | G8 | ops |
| O13 | Multi-recipient envelope semantics and BCC privacy, replay/duplicate-delivery semantics | G3/G4 | crypto/mail |
| O14 | Graph tenant isolation strategy (separate DB vs shared scoped labels) and external model egress controls | G5 | backend/security |

Baseline decisions: email-first, React not Next.js, Neo4j hybrid GraphRAG, six agents, full research-grade build. Other implementation choices are proposed and should be validated, not treated as user-confirmed. See [ADRs](../decisions/README.md).
