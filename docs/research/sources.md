# Source notes and primary references

Source baseline: supplied `avishkaar.pdf` (6 pages), project conversation covering combined SecureMailScope/Post-Quantum Email Wrapper, six agents, React/Vite replacement and Neo4j GraphRAG. The PDF is a prior AI-generated proposal, not an official SIH specification. Page 2 describes security tiers; pages 3–4 example envelope code; pages 5–6 combined audit/remediate/verify modules. The code does not fully implement the described hybrid exchange, authenticated metadata or replay handling; the present docs correct these as design requirements. Original SIH PID/issuer and complete competition alignment not independently verified. Earlier generated architecture graphics are not authoritative (one depicted a generic knowledge platform, another suggested native PQC interoperability without specifying endpoint wrapper). Mermaid diagrams in architecture are the baseline.

## Checked primary references (2026-12-17)

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) — key encapsulation standard.
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) — signature standard.
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) — handshake and encryption visibility.
- [Open Quantum Safe liboqs](https://github.com/open-quantum-safe/liboqs) and [security policy](https://openquantumsafe.org/liboqs/security) — research/prototype use; not a production provider for sensitive data.
- [Neo4j GraphRAG Python](https://neo4j.com/docs/neo4j-graphrag-python/current/) and [retrieval guide](https://neo4j.com/docs/neo4j-graphrag-python/current/user_guide_rag.html) — vector, keyword and graph-based retrieval options.
- [LangGraph persistence](https://langchain-ai.github.io/langgraph/concepts/persistence/) and [interrupts](https://langchain-ai.github.io/langgraph/concepts/human_in_the_loop/) — checkpoint and human approval support.

## Reading / knowledge-base ingestion candidates (verify editions, applicability and licensing during ingestion)

- [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), NIST transition guidance.
- [RFC 5321 SMTP](https://www.rfc-editor.org/rfc/rfc5321), [RFC 3207 STARTTLS](https://www.rfc-editor.org/rfc/rfc3207), [RFC 9051 IMAP4rev2](https://www.rfc-editor.org/rfc/rfc9051), [RFC 1939 POP3](https://www.rfc-editor.org/rfc/rfc1939), [RFC 2045 MIME](https://www.rfc-editor.org/rfc/rfc2045), [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml).
- ETSI GS QKD 014 (verify exact edition and simulation scope), NVD/CVE, MITRE ATT&CK/CWE, CERT-In advisories.
- [Wireshark docs](https://www.wireshark.org/docs/), [liboqs-python](https://github.com/open-quantum-safe/liboqs-python), [FastAPI](https://fastapi.tiangolo.com/), [React](https://react.dev/), [Vite](https://vite.dev/), [React Flow](https://reactflow.dev/), [Cytoscape.js](https://js.cytoscape.org/).

Record URL, exact version/date, hash, license, source section and reviewer for ingested material. Check errata and supersession. Do not claim compliance or future-proof guarantees from the standards alone. Exact dependencies/provider support not tested in this documentation task.
