# Instructions for contributors and coding agents

Read [overview](overview.md), [system](architecture/system.md), [requirements](planning/requirements.md), and [threat model](architecture/threat-model.md) before coding. Read the relevant spec and ADR before changing a component. Keep email security at the center; do not turn CipherIQ into a generic GraphRAG assistant.

- Work in vertical slices; select requirement IDs, state dependencies, implement real services and tests, then update documentation and tracker with evidence. Never mark a requirement verified without executing its tests. Mock fixtures must be labelled and isolated from live mode.
- Use React/Vite/TypeScript, FastAPI/Python, PostgreSQL, Redis, Neo4j/GraphRAG, separate endpoint crypto service. No Next.js or standalone vector database unless a new ADR changes the baseline.
- Keep LLMs outside private-key, plaintext and raw-packet trust boundaries. No arbitrary shell, unscoped Cypher, direct policy writes or unapproved mail-server configuration changes. Treat email, captures, documents and tool results as untrusted data. Authorization is external to the LLM.
- Do not invent crypto protocols or claim production security. liboqs is for synthetic lab data. Implement a provider interface; hybrid construction requires review and versioned test vectors before interoperability claims. Do not silently downgrade. Verify transport and message protection independently.
- Use typed Pydantic contracts, stable IDs, tenant scope, parameterized queries, DB migrations, transactional outbox, idempotency and structured errors. Validate user-provided filenames and sizes; use secrets injection and redacted logs. No hardcoded credentials.
- Add unit/integration/negative/tenant-isolation tests. Default local runs to isolated cyber range. Never scan or test third-party systems without explicit authorization. Do not commit PCAPs containing real credentials, decrypted mail, keys, or production data.
- For architecture/scope changes, create an ADR and update the traceability tracker, diagram, interfaces and affected runbooks. Record unknowns as open rather than silently assuming success.

Implementation order: range and contracts → forensics/risk and crypto/key service in parallel → SMTP/IMAP integration → graph and ML → policy/agents → verification/dashboard/reporting → hardening and release. Start with the smallest real end-to-end flow.
