from html import escape
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SHOTS = ROOT / "tmp" / "pdfs" / "screenshots"
ARCH_IMG = ROOT / "docs" / "architecture" / "diagrams" / "cipheriq-architecture.png"

# Each entry: dict with metadata, walkthrough, under_the_hood, terms, qna (3 pairs)
SCREENS = [
    {
        "title": "Guided Story",
        "route": "/demo",
        "shot": "01_demo.png",
        "roles": "analyst (Stages 1-3), approver (Stage 4), operator (Stage 5)",
        "endpoints": "GET /captures, GET /findings, GET /posture, GET /remediation/plans, GET /verification",
        "purpose": (
            "Connects CipherIQ's capabilities into one jury-friendly story around a single question: "
            "\"Can someone collect an email today and read it when quantum computers become powerful enough?\" "
            "Walks non-specialists through Observe -> Explain the risk -> Investigate -> Protect -> Verify while linking out to deep technical screens."
        ),
        "walkthrough": [
            "Open Guided Demo first during a pitch so judges see the end-to-end narrative before diving into individual tabs.",
            "Step through Stage 1 (Observe) to show live uploaded captures and SHA-256 verification.",
            "Step through Stage 2 (Explain) to illustrate the HNDL timeline (collect today -> store -> decrypt later) and expand Technical details if asked.",
            "Move through Stage 3 (Investigate), Stage 4 (Protect with human approval), and Stage 5 (Verify), noting that Message protection and Mail transport are evaluated as two separate rows."
        ],
        "under_the_hood": [
            "Frontend orchestration layer (`GuidedDemoPage.tsx`) backed by real React Query hooks (`useCaptures`, `useFindings`, `usePosture`, `useRemediationPlans`, `useVerifications`)—not static mock slides.",
            "Plain-language translation (`plainLanguage.ts`) maps raw codes (`KEX_CLASSICAL`, `MAIL_PLAINTEXT`, `unknown`) into executive summaries while keeping hashes, rule IDs, and endpoints inside expandable `TechnicalDetails`.",
            "Stage 5 binds live `useVerifications()` results rather than assuming success after sending mail: if no independent receipt or verification job ran yet, it explicitly renders 'Not enough evidence yet'.",
            "Every stage deep-links cleanly to `/forensics`, `/findings`, `/graph`, `/remediation`, or `/mail` without losing tenant or RBAC context."
        ],
        "terms": [
            ("Observe", "Inspect real captured packets (`libpcap`/`pcapng`) rather than trusting server config claims."),
            ("HNDL", "Harvest Now, Decrypt Later: storing encrypted classical traffic today to break with future CRQCs."),
            ("TechnicalDetails", "Progressive disclosure drawer hiding hashes, UUIDs, and rule IDs until needed."),
            ("Two-row Verdict", "Separates endpoint message PQC protection from SMTP/IMAP transport posture.")
        ],
        "qna": [
            ("Why put a Guided Demo page on top of an operational security console?",
             "Operational dashboards organize by subsystem (forensics, graph, approvals, mail), which forces a first-time evaluator to stitch the story together mentally. `/demo` presents the 5-stage causal narrative while reading the exact same live PostgreSQL/Neo4j state."),
            ("Does Stage 5 ever fake a green Verified badge after sending a PQC email?",
             "No. Sending an email on `/mail` proves local `HYBRID_PQC_V1` wrapping works; Stage 5 reads `GET /api/v1/verification` and only turns green if the independent verification service has recorded a verified verdict."),
            ("Can an analyst approve a remediation plan directly inside Stage 4?",
             "No. Separation of duties is server-enforced: `analyst` can propose plans, but only a user with an `approver` JWT can sign off on a plan hash.")
        ],
    },
    {
        "title": "Security Overview",
        "route": "/overview",
        "shot": "02_overview.png",
        "roles": "viewer, analyst, operator, approver, auditor, admin",
        "endpoints": "GET /assets, GET /findings, GET /posture, GET /captures",
        "purpose": (
            "Provides a real-time executive snapshot of the selected tenant's infrastructure exposure: "
            "discovered assets, open rule-backed findings, overall quantum readiness status, and evidence coverage ratio."
        ),
        "walkthrough": [
            "Point out the top header bar first: `LIVE MODE` badge, active `Signed in:` identity, `Tenant` switcher (`tenant-a`/`tenant-b`), and `Role` selector.",
            "Click the 'Start guided demo' banner if pivoting into a structured walkthrough.",
            "Read the four KPI summary tiles: Assets, Open Findings, Quantum Posture, and HNDL Exposure / Coverage.",
            "Point out how clicking any tile jumps directly into its drill-down page."
        ],
        "under_the_hood": [
            "Executes four parallel tenant-scoped `GET` queries via TanStack Query (`useAssets`, `useFindings`, `usePosture`, `useCaptures`) keyed by `(tenant, role)` in `authStore`.",
            "Preserves fail-closed semantics: if `posture.overall_status` is `unknown` or `failed`, the tile reflects that honestly rather than averaging partial dimensions into an optimistic score.",
            "Tenant isolation is enforced server-side from the signed JWT `tenant_id` claim—changing the Tenant dropdown issues a fresh scoped token and invalidates cached queries.",
            "Unknown states display explicit coverage percentages (`observed_weight / applicable_weight`) instead of silent zeros."
        ],
        "terms": [
            ("Tenant Isolation", "Strict logical separation of assets, captures, findings, and graphs per `tenant_id`."),
            ("Evidence Coverage", "Fraction of applicable posture checks directly supported by observed packet or endpoint evidence."),
            ("Critical Override", "Any open critical transport finding that forces overall posture to `Failed`."),
            ("Fail-Closed", "Defaulting to `unknown` or `blocked` whenever required proof is absent.")
        ],
        "qna": [
            ("Why isn't there one combined /overview backend endpoint?",
             "Each domain service (Inventory, Findings, Risk Engine, Forensics) exposes clean REST endpoints with independent pagination and RBAC; the frontend composes them cleanly via React Query caching."),
            ("What happens when I switch Tenant from `tenant-a` to `tenant-b`?",
             "`useAuthStore` requests a tenant-b scoped JWT from `/api/v1/auth/dev-token` (in lab mode) and clears/refetches all queries. All SQL queries filter `WHERE tenant_id = auth.tenant_id`, returning zero tenant-a rows."),
            ("Why can Quantum Posture show `Failed` even when `HYBRID_PQC_V1` emails are working?",
             "Because `MAIL_PLAINTEXT`, `TLS_DEPRECATED`, or `CERT_INVALID` findings on network transport trigger a critical policy override—message encryption alone doesn't fix insecure transport servers.")
        ],
    },
    {
        "title": "Packet & TLS Forensics",
        "route": "/forensics",
        "shot": "03_forensics.png",
        "roles": "analyst (upload & view), viewer/operator/auditor/admin (view)",
        "endpoints": "POST /captures (multipart), GET /captures, GET /jobs/{id}, GET /sessions, POST /probes",
        "purpose": (
            "Ingests authorized packet captures (`pcap`/`pcapng`) passively without touching production mail servers, "
            "reconstructs SMTP/IMAP/TLS handshakes, extracts timing/flow stats for ML, and records cryptographic proof per session."
        ),
        "walkthrough": [
            "Ensure Role is `analyst`. Select a capture in the table (such as `demo_01_mx_primary_lan_pqc_downgrade.pcap`) to inspect its reconstructed TCP/TLS sessions below.",
            "Click any session row to view the exact negotiated TLS version, cipher suite, named group (`X25519` vs `X25519MLKEM768`), visibility (`verified`/`partial`/`unknown`), and unobserved fields.",
            "During a live demo, upload `cyber-range/captures/demo_live_04_hndl_bulk_harvest.pcap` using scope `5c0be000-0000-4000-8000-000000000001` and watch the async job complete."
        ],
        "under_the_hood": [
            "Browser pre-checks file extension (`.pcap`, `.pcapng`, `.cap`), 100 MiB size limit, and libpcap/pcapng magic bytes (`pcap.ts`); backend re-validates size, magic bytes, and authorized scope boundary.",
            "Raw capture bytes are SHA-256 hashed and persisted in content-addressed `LocalObjectStore` (`sha256` + `size_bytes`), guaranteeing tamper-evident chain-of-custody for `/reports`.",
            "Async capture job (`process_capture_job`) parses Ethernet/IPv4/TCP streams, SMTP `EHLO`/`STARTTLS`, IMAP capabilities, TLS `ClientHello`/`ServerHello` supported groups & key-share extensions, plus 23 flow-timing/volume/context features.",
            "Outputs automatically feed three downstream engines in one pipeline: deterministic rule auditor (`tls_audit/rules.py`), Neo4j graph projector, and `iforest-v2` anomaly scorer."
        ],
        "terms": [
            ("Passive Observation", "Analyzing recorded traffic offline without injecting probes into live hosts."),
            ("STARTTLS Strip", "Attack where an intermediary removes `STARTTLS` from SMTP `EHLO`, forcing cleartext mail."),
            ("Visibility: Partial", "In TLS 1.3, server certificates and mail bodies are encrypted, so passive sniffers mark hidden fields `unknown`."),
            ("Scope Boundary", "UUID (`authorized_scopes`) enforcing explicit authorization before ingestion or probing.")
        ],
        "qna": [
            ("How does CipherIQ know if TLS 1.3 used hybrid PQC vs classical key exchange if TLS 1.3 is encrypted?",
             "The TLS 1.3 `ClientHello` and `ServerHello` are sent in cleartext before handshake encryption starts, exposing `supported_versions`, cipher suites, and the negotiated `key_share` group ID (`0x11EC` = `X25519MLKEM768` vs `0x001D` = `X25519`)."),
            ("Why do TLS 1.3 sessions show `Visibility: partial` instead of `verified`?",
             "Because in TLS 1.3 the Server Certificate and post-handshake payloads are encrypted on the wire. CipherIQ refuses to guess hidden certificate validity and explicitly logs an `OBSERVABILITY_GAP`."),
            ("Are captured emails or passwords stored in Postgres during PCAP ingestion?",
             "No. The parser extracts session metadata, handshake parameters, and statistical flow counts only; application payloads are never indexed or displayed.")
        ],
    },
    {
        "title": "Findings",
        "route": "/findings",
        "shot": "04_findings.png",
        "roles": "viewer, analyst, operator, approver, auditor, admin",
        "endpoints": "GET /findings, GET /findings/{id}, POST /remediation/plans",
        "purpose": (
            "Presents deterministic, rule-backed cryptographic and protocol weaknesses discovered across sessions, "
            "each anchored to concrete packet evidence IDs and actionable remediation guidance."
        ),
        "walkthrough": [
            "Filter findings by severity (`critical`, `high`, `medium`) or rule ID (`KEX_CLASSICAL`, `MAIL_PLAINTEXT`, `TLS_DEPRECATED`).",
            "Click `Details` on a finding to inspect its plain-language risk explanation alongside technical evidence locators and unknown fields.",
            "Click 'Explore evidence graph' to jump straight into `/graph` pre-loaded with that finding's asset and CVE/CWE advisory path."
        ],
        "under_the_hood": [
            "Generated deterministically by 8 rules in `backend/app/tls_audit/rules.py`: `MAIL_PLAINTEXT`, `TLS_DEPRECATED`, `TLS_WEAK_CIPHER`, `CERT_INVALID`, `KEX_NO_FS`, `KEX_CLASSICAL`, `UPGRADE_MISSING`, and `OBSERVABILITY_GAP` (plus positive `HYBRID_KEX_OBSERVED`).",
            "Every finding stores an immutable `evidence_ids` array (linking back to `capture:<uuid>` and `session:<uuid>`), deterministic `rule_id`, `severity`, `visibility`, and `unknown_reason` when visibility isn't full.",
            "Rule hits create `Asset` <-> `NetworkSession` <-> `Finding` <-> `CryptoAlgorithm` relationships in Neo4j for explainable GraphRAG traversal.",
            "Zero heuristic guessing: rules evaluate exact protocol fields from the parser (`tls_version`, `cipher_suite`, `negotiated_group`, `starttls_upgraded`)."
        ],
        "terms": [
            ("KEX_CLASSICAL", "Key exchange used X25519/ECDHE without post-quantum KEM; vulnerable to HNDL."),
            ("KEX_NO_FS", "Static RSA key exchange lacking ephemeral forward secrecy."),
            ("UPGRADE_MISSING", "SMTP client/server offered or failed to complete mandatory `STARTTLS` upgrade."),
            ("Evidence Locator", "Tamper-evident reference linking a finding back to exact capture SHA-256 and stream ID.")
        ],
        "qna": [
            ("Why rely on deterministic rules here instead of an LLM or ML classifier?",
             "Compliance and auditability require zero hallucination: whether a handshake negotiated TLS 1.0 or classical X25519 is a verifiable boolean fact from packet bytes, so deterministic rules eliminate false-positive policy blocks."),
            ("What does an `OBSERVABILITY_GAP` info finding mean?",
             "It is an honest transparency marker: passive sniffing observed encrypted TLS 1.3 traffic and could not verify the server certificate without endpoint telemetry or active probing."),
            ("How do findings connect directly to remediation?",
             "Each finding `rule_id` maps deterministically in `policies/remediation.py` to pre-typed, bounded remediation actions (`enable_hybrid_pqc`, `enforce_min_tls`, `enforce_starttls`, `replace_certificate`).")
        ],
    },
    {
        "title": "Quantum Posture",
        "route": "/quantum",
        "shot": "05_quantum.png",
        "roles": "viewer, analyst, operator, approver, auditor, admin",
        "endpoints": "GET /posture, GET /risk/roadmap (via posture payload)",
        "purpose": (
            "Quantifies PQC migration readiness across 5 independent security dimensions, enforces critical policy overrides, "
            "evaluates HNDL exposure lifetimes, and orders remediation into a phased migration roadmap."
        ),
        "walkthrough": [
            "Point out the three top cards: Overall Status (`Failed` vs `Passed`/`Unknown`), Evidence Coverage (`100%`), and assessment timestamp.",
            "Highlight the red **Critical policy override** banner: show judges how open `MAIL_PLAINTEXT` / `TLS_DEPRECATED` / `KEX_NO_FS` violations force `Failed` even when Message Quantum Resistance scores high.",
            "Show the 5-dimension bar chart (`Transport security`, `Message quantum resistance`, `Identity assurance`, `Message integrity`, `Key management`) and scroll to the phased Migration Roadmap."
        ],
        "under_the_hood": [
            "Implemented in `backend/app/risk_engine/scorer.py` (`WEIGHTS_VERSION = risk-weights-v1.0.0`): Message Quantum Resistance (35%), Transport Security (25%), Identity Assurance (15%), Message Integrity (15%), Key Management (10%).",
            "Enforces 5 `CRITICAL_OVERRIDE_RULES` (`MAIL_PLAINTEXT`, `TLS_DEPRECATED`, `TLS_WEAK_CIPHER`, `CERT_INVALID`, `KEX_NO_FS`): any single open critical finding forces `overall_status = 'failed'` regardless of weighted score.",
            "Missing dimensions never receive default pass points: if `overall_coverage < 1.0` or any dimension is `unknown`, no aggregate passing posture is published (`overall_status = 'unknown'`).",
            "`risk_engine/roadmap.py` generates a dependency-ordered migration roadmap (Transport Baseline -> Certificate Hygiene -> Application Hybrid PQC -> Transport Hybrid PQC) using Mosca's theorem (`confidentiality_years`)."
        ],
        "terms": [
            ("5 Risk Dimensions", "Independently scored vectors preventing strong message crypto from masking broken transport."),
            ("Critical Override", "Fail-closed rule forcing `Failed` whenever cleartext mail, weak TLS, or invalid certs remain open."),
            ("Mosca / HNDL Exposure", "Data confidentiality lifetime (`confidentiality_years`) exceeding PQC migration time."),
            ("Migration Roadmap", "Dependency-ordered remediation phases with effort estimates and blocking prerequisites.")
        ],
        "qna": [
            ("Why did Transport Security score 0 while Message Quantum Resistance scored high?",
             "That is intentional separation of layers: Alice and Bob's local `HYBRID_PQC_V1` message wrapping raises Message Quantum Resistance, while legacy/plaintext captures on the mail gateway keep Transport Security at 0 until MTA TLS is fixed."),
            ("How do you calculate the overall posture score when some checks are unknown?",
             "We don't fudge it: each dimension calculates its own `coverage_ratio = observed_weight / applicable_weight`. Unobserved checks earn 0 pass credit, and any unknown required dimension blocks a `Passed` verdict."),
            ("Can ML anomaly flags lower the Quantum Posture score?",
             "No. By strict architectural invariant (`ADR-007`), `iforest-v2` anomalies are purely advisory triage signals (`collect_more_evidence`) and never alter deterministic posture scores.")
        ],
    },
    {
        "title": "GraphRAG Explorer",
        "route": "/graph",
        "shot": "06_graph.png",
        "roles": "analyst, operator, approver, auditor, admin",
        "endpoints": "GET /graph/templates, POST /graph/query, GET /knowledge/search",
        "purpose": (
            "Visualizes multi-hop dependency paths across network assets, observed sessions, cryptographic algorithms, "
            "findings, and cited NIST/CWE/RFC advisories—preventing LLM hallucinations with deterministic graph provenance."
        ),
        "walkthrough": [
            "Select a template such as `Assets affected by algorithm`, type or pick `RSA-2048` (or `X25519`), keep `Max depth = 2`, and click `Run query`.",
            "Click any red/amber node in the interactive Cytoscape graph to populate the **Selected node** inspector on the right (showing full metadata and source SHA-256).",
            "Switch tabs to `Nodes table` / `Edges table` for accessible tabular inspection and show **Evidence references** linking findings to advisory chunks."
        ],
        "under_the_hood": [
            "Backed by Neo4j knowledge graph + deterministic 384-d hash-embedded advisory chunks (`ADVISORY-BUNDLE-2026-01`, NIST FIPS 203/204, CWE-319/295/327, CVE-2023-48795 Terrapin pattern).",
            "Zero free-form Cypher from the UI or LLM: `POST /graph/query` executes strictly allowlisted Cypher templates parameterized with validated regex/UUID bounds and capped at `max_depth <= 3` and 150 displayed nodes.",
            "Strict multi-tenant isolation (`tenant_node_key(tenant_id, label, id)`): queries assert `n.tenant_id = $tenant_id` (or `namespace = 'public'` for curated standards) and reject cross-tenant parameter injection with `AppError`.",
            "Supports 1-hop interactive node expansion and keyword search (`GET /knowledge/search`) used simultaneously by LangGraph agents."
        ],
        "terms": [
            ("Allowlisted Templates", "Pre-vetted Cypher queries preventing Cypher injection and unbounded graph traversals."),
            ("Hybrid GraphRAG", "Combines structural asset->session->finding paths with cited standard/advisory text chunks."),
            ("150-Node Display Cap", "Client/server bounding guard ensuring predictable browser rendering and latency."),
            ("Tenant Node Key", "Composite graph key prefixing every tenant-private node with `tenant_id`.")
        ],
        "qna": [
            ("How is GraphRAG better here than standard vector-only RAG over NIST PDFs?",
             "Vector RAG only tells an LLM what FIPS 203 says in general; GraphRAG connects exact tenant facts (`mail.cipheriq.test -> HANDLES -> Session -> NEGOTIATES -> X25519`) to the exact CWE/FIPS chunk, grounding every claim in observed evidence."),
            ("Can a malicious prompt or user parameter execute arbitrary Cypher (`DETACH DELETE`)?",
             "No. Users and agents can only pick allowlisted `template_id`s; parameters are strictly type/character validated and tenant-scoped, and free-form Cypher endpoints do not exist (`test_security.py` explicitly verifies injection denial)."),
            ("Why cap traversal depth at 3 and canvas display at 150 nodes?",
             "In real captures with hundreds of sessions, unbounded expansions blow up query latency and turn graphs unreadable. Depth 3 captures Asset -> Session -> Finding -> Threat -> Mitigation cleanly.")
        ],
    },
    {
        "title": "Agent Orchestration",
        "route": "/agents",
        "shot": "07_agents.png",
        "roles": "analyst (start/cancel), analyst/approver/operator/auditor/admin (view)",
        "endpoints": "POST /agents/runs, GET /agents/runs, GET /agents/runs/{id}, POST /agents/runs/{id}/cancel, WS /ws/agents/runs/{id}",
        "purpose": (
            "Runs a bounded 6-agent LangGraph investigation over selected assets and scope, streaming redacted tool calls in real time "
            "and synthesizing an actionable Remediation Plan awaiting human sign-off—while never letting the AI execute changes autonomously."
        ),
        "walkthrough": [
            "Show **Recent investigations** at the bottom—click `Open run` on a saved run (or pick assets and click `Start run` as `analyst` for a live run).",
            "Walk through the **Investigation timeline** (plain-language summary of Found -> Connected -> Proposed -> Waiting for a person) and expand the **6-Agent Execution Graph** (`React Flow`) to inspect specialist roles.",
            "Show the redacted tool-call feed (notice zero raw keys/passwords/CoT) and click the linked **Open plan in Remediation** button."
        ],
        "under_the_hood": [
            "Orchestrated via a LangGraph supervisor (`backend/app/agents/`) coordinating 6 specialists: `Reconnaissance` -> `Risk Intelligence` -> `Threat Intelligence` -> `Compliance` -> `Remediation` -> `Verification` (using Gemini LLM when configured or deterministic safe fallback).",
            "Strict tool safety: agents only call read-only queries + `create_remediation_plan_draft`; tools check tenant ownership & scope boundaries (`403` otherwise) and enforce a hard max tool-call budget.",
            "Runs persist fully in PostgreSQL (`agent_runs` and `agent_events`) and stream live updates over WebSocket (`/api/v1/ws/agents/runs/{id}`) with server-side secret redaction.",
            "Even if an agent proposes a plan, the plan pauses in `awaiting_approval` and cannot mutate policies or endpoints without a separate `approver` + `operator`."
        ],
        "terms": [
            ("Supervisor Graph", "LangGraph state machine routing tasks sequentially across 6 specialized roles."),
            ("Tool Budget", "Maximum tool invocations per run preventing runaway LLM loops or cost spikes."),
            ("Redacted Event Feed", "Server-scrubbed log of tool inputs/outputs omitting secrets, tokens, and raw prompt CoT."),
            ("Proposal-Only Write Path", "Agents may draft remediation plans, never approve or execute them.")
        ],
        "qna": [
            ("What prevents the LLM from hallucinating remediation commands or taking destructive action?",
             "Two layers: (1) agents have no shell, SQL, or endpoint-execution tools—only typed queries and `create_remediation_plan_draft` backed by `RemediationGateway`; (2) every action is bound by a SHA-256 `plan_hash` that a human approver must confirm."),
            ("Are agent runs lost when I switch tabs or refresh the page?",
             "No. Runs and every step event persist in PostgreSQL (`agent_runs`, `agent_events`) and reload immediately via `GET /api/v1/agents/runs`."),
            ("What happens if an agent run stalls or the LLM API hits rate limits?",
             "Analysts can halt any active run via `POST /agents/runs/{id}/cancel`, and the orchestrator degrades gracefully when LLM credentials are missing/throttled without dropping deterministic facts.")
        ],
    },
    {
        "title": "Remediation & Approvals",
        "route": "/remediation",
        "shot": "08_remediation.png",
        "roles": "approver (approve/deny), operator (execute & verify), analyst (propose)",
        "endpoints": "GET /remediation/plans, POST /remediation/plans, POST /plans/{id}/approve, POST /plans/{id}/execute, POST /verification, GET /verification",
        "purpose": (
            "Enforces human-in-the-loop governance and two-person Separation of Duties before any cryptographic policy change occurs: "
            "cryptographically binding human approval to an exact plan hash, executing idempotently, and verifying outcomes independently."
        ),
        "walkthrough": [
            "Open a saved plan (`awaiting_approval`) or click `View all saved plans` to show persisted history (drafted, approved, executed).",
            "Switch Role to `approver`, show the SHA-256 `PLAN_HASH`, type the required hash prefix + reason, and click **Approve**.",
            "Switch Role to `operator` (Separation of Duties!), execute the approved plan, then click **Trigger verification** and inspect the separate Message vs Transport verification result."
        ],
        "under_the_hood": [
            "Every plan computes a canonical SHA-256 `plan_hash` over `(tenant_id, target_asset_ids, finding_ids, actions, policy_version)` (`policies/remediation.py`). Any tampering invalidates approval.",
            "RBAC Separation of Duties: `analyst` drafts plans (`POST /remediation/plans`), only `approver` can call `/approve` (verified server-side against `plan_hash` & expiry TTL), and only `operator` can call `/execute` with an `Idempotency-Key`.",
            "Execution creates/activates fail-closed policy mandates (`HYBRID_PQC_V1`, `min_tls_version: 1.3`, `allow_legacy_fallback: false`) signed with HMAC-SHA256 for endpoints, and records `ActionExecution` + `latest_action_id`.",
            "Independent `verification-service` runs up to 3 verification jobs per action (`POST /verification`), checking endpoint capabilities/receipts separately from passive transport captures (`before_state` vs `after_state`)."
        ],
        "terms": [
            ("Canonical Plan Hash", "SHA-256 digest locking human approval to exact targets, actions, and policy version."),
            ("Separation of Duties", "Enforcing distinct `analyst` (propose), `approver` (decide), and `operator` (execute) roles."),
            ("Idempotency-Key", "Header ensuring repeated Execute clicks never double-apply state changes."),
            ("Rollback Note", "UI honestly states when an action is not auto-reversible via API v1.")
        ],
        "qna": [
            ("Can the same person who drafted or triggered the agent run also approve and execute it?",
             "No. Role-based checks (`require_roles('approver')` vs `require_roles('operator')` vs `analyst`) enforce separate authorizations on the backend."),
            ("What if a plan is modified or its approval expires before execution?",
             "`RemediationGateway` recomputes the plan hash and verifies `approval.plan_hash == plan.plan_hash` and `now < approval.expires_at`. Stale or mismatched approvals are rejected (`test_security.py`)."),
            ("Why doesn't executing `enable_hybrid_pqc` mark all PCAP transport findings resolved?",
             "Because `enable_hybrid_pqc` activates endpoint message protection (`HYBRID_PQC_V1`); passive mail-relay TLS upgrades require separate server-side MTA configuration, so CipherIQ reports remaining transport risks honestly.")
        ],
    },
    {
        "title": "Secure Mail",
        "route": "/mail",
        "shot": "09_mail.png",
        "roles": "All signed-in UI roles (communicates directly with local endpoint bridges)",
        "endpoints": "Alice 127.0.0.1:8101 & Bob 127.0.0.1:8102 (/bridge/v1/session, /status, /recipients/{email}, /messages, /inbox, /outbox)",
        "purpose": (
            "Demonstrates real end-to-end quantum-safe email (`HYBRID_PQC_V1`) flowing from Alice's device through untrusted Postfix/Dovecot mail relays "
            "to Bob's device—proving plaintext and private keys never leave local endpoints."
        ),
        "walkthrough": [
            "Highlight the animated **How message protection works** flow diagram at top (`1. Alice's device` -> `2. Security added here [LOCAL]` -> `3. Mail server stores encrypted envelope` -> `4. Bob's device`), or click `Protected send`, `Revoked hold`, and `Tamper rejected` buttons.",
            "Show both Alice's and Bob's endpoint cards display green `Connected`, compose a test message to `bob@cipheriq.test` (seeing green `HYBRID_PQC_V1 key active`), and click **Protect & send**.",
            "Click **Refresh** on Bob's inbox, open the message to show decrypted plaintext locally + mail server ciphertext preview (`Plaintext: None (0 matches)`), then demo fail-closed hold with `carol@lab.cipheriq.test` (revoked) or **Simulate tamper**."
        ],
        "under_the_hood": [
            "Zero central plaintext: React talks exclusively over loopback (`127.0.0.1:8101`/`8102`) using per-tab `X-CipherIQ-Bridge-Session` tokens; backend API never receives email subjects, bodies, attachments, or private keys.",
            "Envelope crypto (`endpoint/crypto_engine/envelope.py`): combines `ML-KEM-768` + ephemeral `X25519` via domain-separated `HKDF-SHA256` (`info=b'CipherIQ-HYBRID_PQC_V1-AES256GCM-v1'`) to derive a 256-bit CEK, encrypts MIME payload with `AES-256-GCM` (bound AAD), and signs envelope with `ML-DSA-65`.",
            "SMTP proxy sends `Content-Type: application/x-cipheriq-envelope` through Postfix -> Dovecot (`/var/mail/bob`), so compromised mail servers see only opaque ciphertext.",
            "Endpoints auto-refresh expiring control-plane dev JWTs (`directory_client.py`), check signed outbound policies (`allow_legacy_fallback: false`), hold messages to revoked/unknown keys (`409`/`404`), and quarantine tampered or replayed envelopes."
        ],
        "terms": [
            ("HYBRID_PQC_V1", "`ML-KEM-768` + `X25519` + `HKDF-SHA256` + `AES-256-GCM` + `ML-DSA-65` profile."),
            ("Loopback Bridge", "Local trusted service (`8101`/`8102`) holding keys and performing encryption/decryption."),
            ("x-cipheriq-envelope", "JSON/MIME wrapper containing KEM ciphertext, nonce, AAD, AES-GCM payload, and ML-DSA signature."),
            ("Fail-Closed Hold", "Blocking outbound delivery if recipient key is revoked, missing, or incompatible—never downgrading to plaintext.")
        ],
        "qna": [
            ("If someone compromises Postfix or Dovecot on the mail server, can they read Alice's emails?",
             "No. We prove this directly on the server (`grep -rn x-cipheriq-envelope /var/mail/`): Dovecot only stores encrypted `application/x-cipheriq-envelope` blobs, while private keys never leave Alice/Bob endpoints."),
            ("Why use hybrid (`ML-KEM-768` + `X25519`) instead of pure `ML-KEM-768`?",
             "NIST/industry best practice: if an unforeseen weakness hits ML-KEM before standardization matures, classical X25519 still protects confidentiality; if a quantum computer breaks X25519, ML-KEM-768 protects confidentiality."),
            ("What happens if someone alters a single byte of ciphertext or replays a message ID in transit?",
             "AES-256-GCM authentication tag verification and ML-DSA-65 signature verification fail immediately on Bob's endpoint, quarantining the message (`Tamper rejected`) instead of displaying corrupted output.")
        ],
    },
    {
        "title": "Assets",
        "route": "/assets",
        "shot": "10_assets.png",
        "roles": "viewer, analyst, operator, approver, auditor, admin",
        "endpoints": "GET /assets, GET /assets/{id}",
        "purpose": (
            "Maintains the tenant-scoped inventory of discovered mail servers, relays, and gateways, tracking criticality "
            "and data confidentiality lifetimes (`confidentiality_years`) needed for HNDL prioritization."
        ),
        "walkthrough": [
            "Open **Settings & tools** (top-right gear icon) -> **Assets**.",
            "Show how uploading the multi-topology PCAPs automatically populated distinct assets (`mail.cipheriq.test`, `172.28.0.21`, LAN/WAN/legacy gateway endpoints) without manual CSV entry.",
            "Click any asset row to inspect its criticality, confidentiality lifetime (e.g., 10 years), linked sessions, and open findings."
        ],
        "under_the_hood": [
            "Assets are auto-discovered and upserted idempotently during capture ingestion (`forensics/ingest.py`) keyed by `(tenant_id, hostname)` with server-side IP/SNI normalization.",
            "Each asset stores `kind` (`mail_server`, `endpoint`), `criticality` (`high`/`medium`/`low`), and `confidentiality_years`, which feeds HNDL priority weighting in `risk_engine/scorer.py`.",
            "Projects directly into Neo4j (`Asset` nodes with `[:HANDLES]` edges to `NetworkSession`), allowing GraphRAG queries to answer 'which high-criticality server uses X25519?'.",
            "Read-only across operational roles; strict `tenant_id` filtering guarantees no cross-tenant asset leakage."
        ],
        "terms": [
            ("Confidentiality Years", "Number of years sensitive mail handled by an asset must remain confidential (HNDL horizon)."),
            ("Asset Discovery", "Passive identification of mail servers/gateways from observed PCAP endpoints and SNI."),
            ("Criticality", "Business impact weight influencing remediation priority and roadmap ordering."),
            ("Asset Projection", "Syncing PostgreSQL inventory rows into Neo4j `Asset` graph nodes.")
        ],
        "qna": [
            ("How does `confidentiality_years` affect risk scoring?",
             "Under Mosca's inequality (`X + Y > Z`), an archive or executive mail server holding 10-year secrets using classical ECDHE today faces immediate HNDL risk even if quantum decryption arrives years later."),
            ("Do admins have to manually enter every mail server before scanning?",
             "No—passive PCAP ingestion discovers server hostnames/IPs automatically and links all sessions and findings to those Asset records."),
            ("Can `tenant-b` see `tenant-a`'s discovered mail servers?",
             "Never. Every PostgreSQL query filters on JWT `tenant_id`, and Neo4j queries enforce tenant-scoped `node_key` prefixes.")
        ],
    },
    {
        "title": "Anomaly intelligence",
        "route": "/ml",
        "shot": "11_ml.png",
        "roles": "analyst, auditor, admin (activation requires admin)",
        "endpoints": "GET /ml/anomalies, GET /ml/models, POST /ml/models/{version}/activate",
        "purpose": (
            "Adds behavioral anomaly detection (`iforest-v2`) to catch covert attacks that evade static handshake rules—"
            "such as HNDL bulk mailbox harvesting, PQC downgrade attempts, and MITM interception relays—explicitly framed as secondary evidence."
        ),
        "walkthrough": [
            "Open **Settings & tools** -> **Anomaly ML**. Show the active model (`iforest-v2`), feature schema (`cipheriq-session-fs/2`), and holdout benchmark table (Rules 0% vs Model 44%-100% on behavioral attacks).",
            "Scroll to **Session anomalies** to show the 229 live scored sessions (`Borderline: 75`, `Normal: 150`, `Insufficient evidence: 4`), filter by capture, and click **Explain** on a top `100%` score session.",
            "Emphasize the engineering honesty banner: ML flags sessions to collect more evidence; it never alters deterministic risk scores or triggers automated blocks."
        ],
        "under_the_hood": [
            "Feature-bagged 4-view Isolation Forest (`backend/app/ml_engine/` following Lazarevic & Kumar KDD 2005): independent forests over `timing` (RTT, handshake, jitter, retrans), `volume` (duration, packets, asymmetry), `protocol` (alerts, RSTs, upgrade/PQC mismatch), and `context` (same-server peer rates & KEX regression).",
            "Final session score = `max` baseline percentile across the 4 views so a subtle timing anomaly (MITM relay) isn't diluted by 20 normal volume features, and `driving_view` identifies exactly which view fired.",
            "Zero label leakage (`tests/benchmarks/`): IPs, ports, hostnames/SNI, cert names, raw payloads, and timestamps are excluded from the 23-feature vector (`cipheriq-session-fs/2`).",
            "Fail-closed coverage guard (`model.py`): sessions ingested without flow stats (< minimum feature coverage) score `None` and report `insufficient_evidence` instead of guessing; holdout metrics: 91% recall, 62% precision, 3% FPR on known networks, PR-AUC 0.90."
        ],
        "terms": [
            ("4-View Isolation Forest", "Separates timing, volume, protocol, and context trees so single-domain anomalies aren't masked."),
            ("Insufficient Evidence", "Honest verdict when flow timing stats are missing (never falls back to 0/normal)."),
            ("Driving View", "Which of the 4 feature groups produced the session's highest anomaly percentile."),
            ("Secondary Evidence", "Advisory triage signal (`collect_more_evidence`) strictly decoupled from deterministic compliance gates.")
        ],
        "qna": [
            ("Why did deterministic rules miss 100% of HNDL bulk harvest and PQC downgrade in your table?",
             "Because an attacker pulling bulk IMAP mailboxes over valid TLS 1.3 ECDHE—or forcing fallback to classical X25519—still completes a spec-valid TLS handshake. Only multi-session volume, asymmetry, and peer context deviations catch it."),
            ("Why don't IPs, ports, or timestamps leak into the ML model?",
             "If a model memorizes `172.28.0.24` = bad, holdout accuracy looks fake-high and breaks on new networks. Excluding identifiers ensures generalization (verified on unseen `wan-congested` topology)."),
            ("Why were those 4 older sessions marked `Insufficient evidence` while the 225 new ones scored `Borderline`/`Normal`?",
             "The 4 initial smoke PCAPs were small handshake captures without full TCP flow timing stats (`coverage = 65%`), so `score_row()` failed closed rather than inventing missing RTT/jitter values.")
        ],
    },
    {
        "title": "Key Directory",
        "route": "/keys",
        "shot": "12_keys.png",
        "roles": "viewer, analyst, operator, approver, auditor, admin (enroll: endpoint/admin, revoke: admin)",
        "endpoints": "GET /identities, GET /keys/{email}, POST /identities, POST /identities/{id}/rotate, POST /identities/{id}/revoke",
        "purpose": (
            "Acts as the central control-plane registry for public `HYBRID_PQC_V1` key bundles (`ML-KEM-768` + `X25519` + `ML-DSA-65` + `Ed25519`), "
            "managing Proof-of-Possession enrollment, versioned key rotation, and immediate fail-closed revocation—without ever holding private keys."
        ),
        "walkthrough": [
            "Open **Settings & tools** -> **Keys** to display the 7 populated identities (`alice@cipheriq.test`, `bob@cipheriq.test`, `ciso@`, `finance-ops@`, `legal-archive@` active; `carol@lab.cipheriq.test` & `contractor-revoked@` revoked).",
            "Expand an identity to inspect its SHA-256 fingerprint, monotonic `key_epoch`, and public key bundle (`ed25519_pk`, `x25519_pk`, `ml_dsa_65_pk` / KEM public keys).",
            "Show how `GET /api/v1/keys/{email}` returns `409 Conflict` for revoked identities—forcing Alice's endpoint to hold outbound mail instead of sending."
        ],
        "under_the_hood": [
            "Every enrollment and rotation validates a cryptographic Proof-of-Possession (`ed25519:` signature or `sha256:` challenge bound to `cipheriq-pop-v1:{email}:{profile}:{fingerprint}`), preventing key spoofing (`policies/key_directory.py`).",
            "Computes deterministic canonical SHA-256 fingerprints over sorted compact JSON (`public_bundle`), enforces optimistic concurrency via `expected_version`, and increments `key_epoch` cleanly on rotation.",
            "Revocation immediately transitions status to `revoked` and returns HTTP `409` on `GET /keys/{email}` so local endpoint bridges (`ControlPlaneClient.lookup_recipient`) raise `UntrustedKeyError` and fail closed.",
            "Zero private keys ever enter `/identities` or PostgreSQL—endpoints generate and store secret keys locally inside container keystores."
        ],
        "terms": [
            ("Proof-of-Possession (PoP)", "Cryptographic challenge proving the enrolling endpoint actually holds the corresponding private key."),
            ("Key Epoch", "Monotonically increasing integer version bumped on each key rotation."),
            ("Bundle Fingerprint", "SHA-256 hash of canonicalized public keys preventing substitution attacks."),
            ("Fail-Closed Revocation", "Revoked identities return `409` on lookup so senders refuse delivery rather than falling back.")
        ],
        "qna": [
            ("If the central CipherIQ database is breached, can an attacker decrypt stored Alice-to-Bob mail?",
             "No. The Key Directory stores ONLY public keys (`public_bundle`), fingerprints, and status metadata. Secret decapsulation (`ML-KEM-768`, `X25519`) and signing (`ML-DSA-65`) keys live solely on local endpoints."),
            ("How do you stop a rogue client from registering fake public keys under Alice's email?",
             "Both identity enrollment and rotation require a valid Proof-of-Possession signature (`ed25519:`) tied to `email + profile + fingerprint`, plus `endpoint`/`admin` RBAC authorization."),
            ("What happens to queued mail if Bob's key is compromised and revoked right before Alice sends?",
             "`ControlPlaneClient.lookup_recipient()` receives `409 Conflict` from `/api/v1/keys/{email}`, and Secure Mail puts the message on `Held` rather than downgrading or sending to a revoked key.")
        ],
    },
    {
        "title": "Policies",
        "route": "/policies",
        "shot": "13_policies.png",
        "roles": "viewer/analyst/operator/approver/auditor (view), admin (create/activate)",
        "endpoints": "GET /policies, POST /policies, POST /policies/{id}/activate, GET /endpoint/policies",
        "purpose": (
            "Governs cryptographic posture through versioned, tenant-scoped policy rules controlling required profiles (`HYBRID_PQC_V1`), "
            "minimum TLS versions, and strict fail-closed legacy fallback prohibitions."
        ),
        "walkthrough": [
            "Open **Settings & tools** -> **Policies** to show active policies such as `Enterprise Outbound PQC Mandate` and `External MX TLS 1.3 + STARTTLS Baseline`.",
            "Point out policy conditions (`required_profile: HYBRID_PQC_V1`, `allow_legacy_fallback: false`, `min_tls_version: 1.3`) and version status (`active` vs `draft`).",
            "Explain how endpoints pull HMAC-signed policy snapshots so a tampered network proxy cannot silently enable `allow_legacy_fallback: true`."
        ],
        "under_the_hood": [
            "Supports draft -> active lifecycle (`POST /policies` -> `POST /policies/{id}/activate` with `expected_version` optimistic locking) plus remediation-triggered policy updates.",
            "Deterministic evaluation uses `deny-wins` precedence: any active `effect: deny` overrides allow rules, and missing directory connectivity fails closed to `HYBRID_PQC_V1` with zero legacy fallback.",
            "Central API serves `/api/v1/endpoint/policies` signed with HMAC-SHA256 (`tenant_id + policy_version + issued_at + policies`); endpoints verify the signature with `hmac.compare_digest` (`directory_client.py`) before enforcing rules.",
            "Version changes emit immutable `AuditLog` entries and tie policy versions directly into remediation plan hashes."
        ],
        "terms": [
            ("Deny-Wins Precedence", "Explicit `deny` policy conditions override any permissive `allow` rule."),
            ("Allow Legacy Fallback", "Boolean flag kept `false` so endpoints never downgrade confidential mail to classical/plaintext."),
            ("HMAC Policy Snapshot", "Cryptographically authenticated policy bundle downloaded and verified by local endpoints."),
            ("Draft vs Active", "Two-step lifecycle ensuring policy edits are reviewed and versioned before taking effect.")
        ],
        "qna": [
            ("What happens if an attacker intercepts traffic between Alice's endpoint and the central API and modifies the policy to allow plaintext?",
             "`ControlPlaneClient.fetch_signed_policies()` verifies the HMAC-SHA256 signature over the canonical JSON snapshot. Any mismatch raises `UntrustedKeyError` and fails closed to `HYBRID_PQC_V1`."),
            ("If the central Policy service goes offline completely, will endpoints fall back to sending unencrypted mail?",
             "No. `evaluate_outbound_policy()` catches `KeyUnavailableError` and returns `(HYBRID_PQC_V1, 0, False)`—failing closed instead of failing open."),
            ("Why link policies to Remediation Plans?",
             "Executing a remediation plan (`enable_hybrid_pqc`) cleanly versions and activates the required policy after human approval, leaving a complete audit trail.")
        ],
    },
    {
        "title": "Forensic Reports & Evidence Manifest",
        "route": "/reports",
        "shot": "14_reports.png",
        "roles": "auditor only (strictly enforced; analyst/approver/operator receive 403)",
        "endpoints": "POST /reports, GET /reports, GET /reports/{id}, GET /reports/{id}/download",
        "purpose": (
            "Generates immutable, point-in-time assessment snapshots across JSON, escaped HTML5, and executive WeasyPrint PDF formats, "
            "complete with a SHA-256 evidence manifest and strict secret redaction."
        ),
        "walkthrough": [
            "Switch Role to `auditor` (point out that an `analyst` gets `403 POLICY_DENIED` on purpose to preserve audit independence!).",
            "Keep scope `5c0be000-0000-4000-8000-000000000001`, pick `PDF`, enter a snapshot label, and click **Generate report**.",
            "Once completed, click **Manifest** to inspect every input artifact's SHA-256 digest and **Download** to show the multi-page executive PDF with plain-language findings, 5-dimension bars, and honest limitations."
        ],
        "under_the_hood": [
            "`build_assessment_snapshot()` captures an immutable point-in-time freeze of tenant, scope, software/rules/weights versions, before/after posture, captures, grouped sessions, findings, verifications, standards mappings, and `evidence_manifest`.",
            "Three consistent deterministic renderers (`reporting/renderers.py`): canonical UTF-8 JSON (`render_json`), XSS-escaped self-contained HTML5 (`render_html`), and SSRF-hardened WeasyPrint 63.1 PDF (`url_fetcher=blocked_url_fetcher`, `base_url=None`).",
            "Output artifacts are stored content-addressed in `LocalObjectStore` with SHA-256 verified on download (`X-Content-Type-Options: nosniff`), never leaking secrets, private keys, email bodies, or LLM chain-of-thought (`reporting/redaction.py`).",
            "Explicitly includes non-certification disclaimers (`Standards mapping only; not certification or audit attestation`)."
        ],
        "terms": [
            ("Evidence Manifest", "Inventory listing every input PCAP/verification artifact, its byte size, and SHA-256 digest."),
            ("SSRF-Hardened PDF", "WeasyPrint configured with `base_url=None` and `blocked_url_fetcher` blocking all external/file URIs."),
            ("Immutable Snapshot", "Frozen state record so re-downloading a past report always yields identical SHA-256 bytes."),
            ("Auditor Separation", "Only the `auditor` role can list, generate, or download forensic reports.")
        ],
        "qna": [
            ("How do you protect PDF generation against Server-Side Request Forgery (SSRF) or XSS?",
             "All dynamic fields pass through HTML entity escaping (`_esc`, verified by XSS tests), and `weasyprint.HTML(..., base_url=None, url_fetcher=blocked_url_fetcher)` explicitly raises `ValueError` on any HTTP/HTTPS/`file://` fetch attempt."),
            ("Why restrict `/reports` strictly to `auditor` when `analyst` uses the rest of the app?",
             "Governance separation: analysts investigate and propose changes, whereas compliance/audit teams pull point-in-time forensic records independently (`test_reporting_audit.py` verifies `403` denial for non-auditors)."),
            ("How can a regulator verify a downloaded PDF wasn't altered after export?",
             "Every report record stores `object_sha256` alongside per-artifact SHA-256 hashes inside the Evidence Manifest, and downloads verify digest integrity against the object store.")
        ],
    },
    {
        "title": "Administration & Audit Logs",
        "route": "/admin",
        "shot": "15_admin.png",
        "roles": "auditor (audit log & admin console), all authenticated (health checks)",
        "endpoints": "GET /health/live, GET /health/ready, GET /audit",
        "purpose": (
            "Provides operational visibility into control-plane liveness/readiness, verified JWT identity context, "
            "and a tamper-evident, server-redacted append-only audit log for end-to-end `correlation_id` tracing."
        ),
        "walkthrough": [
            "Ensure Role is `auditor` and open **Settings & tools** -> **Admin**.",
            "Show the three top cards: `API Liveness` (`ok`), `Database Readiness` (PostgreSQL connectivity + Live Control Plane status), and `Active Context & Scope` (decoded JWT tenant, actor, role).",
            "Filter the **Redacted Append-Only Audit Log** by action (e.g., `report.accessed`, `endpoint.telemetry`, `capture.uploaded`), pointing out `[REDACTED]` scrubbing and `correlation_id` tracing."
        ],
        "under_the_hood": [
            "`/health/live` verifies FastAPI process responsiveness; `/health/ready` runs live dependency probes against PostgreSQL before reporting ready.",
            "Every privileged action across captures, identities, policies, agent runs, approvals, executions, endpoint telemetry, and reports writes an append-only row into `audit_logs`.",
            "Before serialization or DB persistence, `reporting/redaction.py` recursively scrubs sensitive keys (passwords, private keys, tokens, mail bodies, chain-of-thought) to `[REDACTED]`.",
            "Supports exact filtering (`action`, `outcome`, `actor_id`) and shares HTTP `X-Request-ID` / `correlation_id` across multi-step workflows for incident forensics."
        ],
        "terms": [
            ("Liveness vs Readiness", "Liveness checks process health; Readiness verifies downstream database availability."),
            ("Append-Only Audit Log", "Immutable historical ledger recording actor, action, resource, outcome, and correlation ID."),
            ("Server-Side Redaction", "Scrubbing sensitive fields (`[REDACTED]`) before saving or returning audit logs."),
            ("Correlation ID", "Request trace UUID linking API calls, background jobs, and audit events end-to-end.")
        ],
        "qna": [
            ("Do endpoints report user emails or message contents into the central Audit Log?",
             "No. Endpoints submit metadata-only telemetry (`dedup_id`, `endpoint_id`, `message_id`, `profile`, `outcome`, `policy_version`), and `redact_dict()` strips any sensitive keys if ever passed."),
            ("Can an `analyst` or `admin` delete or hide entries in the Audit Log?",
             "There are zero `DELETE` or `PATCH` endpoints on `/audit`, and `GET /audit` is restricted to the independent `auditor` role."),
            ("How would an incident responder trace a failed remediation approval across services?",
             "By copying the `correlation_id` from the `/admin` audit row (or any `ApiError` banner in the UI) and filtering related events and job logs by that exact UUID.")
        ],
    },
]

RBAC_ROWS = [
    ("viewer", "Read assets, forensics, findings, posture, keys, policies", "Cannot upload, run agents, propose/approve/execute, or view ML/reports/audit"),
    ("analyst", "All viewer + upload PCAPs, run GraphRAG/ML/Agents, propose plans", "Cannot approve plans, execute changes, activate policies, or export reports"),
    ("approver", "Review plans, sign off with canonical plan_hash, read verification/runs", "Cannot execute changes or draft new plans/policies"),
    ("operator", "Execute approved plans (Idempotency-Key), trigger verification, poll jobs", "Cannot approve its own plans or view auditor-only reports"),
    ("auditor", "Generate/download JSON/HTML/PDF reports, inspect redacted Audit Log", "Read-only governance; cannot alter policies, keys, or plans"),
    ("admin", "Create/activate policies, revoke keys, activate ML models, view ops", "Cannot bypass human approval hashes or forge endpoint PoP"),
    ("endpoint", "Enroll/rotate own public key (PoP), fetch signed policies, emit telemetry", "Cannot read tenant captures/findings/plans/audit logs"),
]


def _fmt(text: str) -> str:
    s = escape(text)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    return s


def _render_list(items, cls=""):
    tag = f'<ul class="{cls}">' if cls else "<ul>"
    return tag + "".join(f"<li>{_fmt(x)}</li>" for x in items) + "</ul>"


def _render_numbered(items):
    return "<ol>" + "".join(f"<li>{_fmt(x)}</li>" for x in items) + "</ol>"


head = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CipherIQ — Complete Screen-by-Screen Technical &amp; Demo Guide</title>
<style>
@page {
  size: A4 portrait;
  margin: 1.25cm 1.25cm 1.4cm;
  @bottom-left {
    content: "CipherIQ · Screen-by-Screen Technical & Jury Q&A Guide";
    font-family: "DejaVu Sans", Arial, sans-serif;
    font-size: 8pt;
    color: #64748b;
  }
  @bottom-right {
    content: "Page " counter(page) " of " counter(pages);
    font-family: "DejaVu Sans", Arial, sans-serif;
    font-size: 8pt;
    color: #64748b;
  }
}
body {
  font-family: "DejaVu Sans", Arial, Helvetica, sans-serif;
  color: #0b1a33;
  font-size: 9.5pt;
  line-height: 1.4;
  margin: 0;
}
h1 { font-size: 24pt; color: #0b1a33; margin: 0 0 2px; }
h2 {
  font-size: 14.5pt;
  color: #003b99;
  border-bottom: 2px solid #0a66ff;
  padding-bottom: 4px;
  margin: 4px 0 8px;
}
h3 {
  font-size: 10.5pt;
  color: #003b99;
  margin: 9px 0 4px;
}
p { margin: 4px 0 8px; }
ul, ol { margin: 4px 0 8px; padding-left: 18px; }
li { margin-bottom: 3.5px; }
code {
  font-family: "DejaVu Sans Mono", Consolas, monospace;
  font-size: 8pt;
  background: #eef4ff;
  color: #1e3a8a;
  padding: 1px 4px;
  border-radius: 3px;
}
.hero {
  background: #0a66ff;
  color: #ffffff;
  border-radius: 10px;
  padding: 14px 18px;
  margin-bottom: 10px;
}
.hero h1 { color: #ffffff; font-size: 20pt; margin: 0 0 4px; }
.hero p { color: #e0ecff; margin: 0; font-size: 9.5pt; }
.box {
  background: #f5f8ff;
  border-left: 4px solid #0a66ff;
  padding: 8px 10px;
  margin: 7px 0;
  border-radius: 0 6px 6px 0;
  font-size: 9pt;
}
.page-break { page-break-before: always; }
.meta-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  font-size: 8pt;
  color: #475569;
  margin-bottom: 4px;
}
.badge {
  display: inline-block;
  background: #eef4ff;
  border: 1px solid #bfd4f7;
  color: #003b99;
  border-radius: 999px;
  padding: 1px 8px;
  font-weight: 700;
  font-size: 7.8pt;
}
.shot {
  margin: 7px 0 9px;
  border: 1px solid #cbd8ec;
  border-radius: 8px;
  overflow: hidden;
  background: #f8faff;
  page-break-inside: avoid;
}
.shot img {
  display: block;
  width: 100%;
  max-height: 11.4cm;
  object-fit: contain;
  background: #ffffff;
}
.arch img { max-height: 10.6cm; }
.shot figcaption {
  padding: 4px 10px;
  font-size: 7.8pt;
  color: #536b82;
  border-top: 1px solid #e2ebf8;
  background: #f5f8ff;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 5px 0 9px;
  font-size: 8.3pt;
}
th, td {
  border: 1px solid #dce6f5;
  padding: 4.5px 7px;
  text-align: left;
  vertical-align: top;
}
th {
  background: #eef4ff;
  color: #0b1a33;
  font-weight: 700;
  font-size: 7.8pt;
  text-transform: uppercase;
}
ol.toc {
  columns: 2;
  column-gap: 20px;
  margin: 4px 0 6px;
  padding-left: 18px;
  font-size: 8.6pt;
}
.terms-grid {
  width: 100%;
  border-collapse: collapse;
  margin: 4px 0 8px;
  font-size: 8.5pt;
}
.terms-grid td {
  padding: 4px 7px;
  border: 1px solid #e2ebf8;
}
.qna-card {
  background: #f8faff;
  border: 1px solid #dce6f5;
  border-left: 4px solid #003b99;
  border-radius: 0 6px 6px 0;
  padding: 6px 10px;
  margin-bottom: 6px;
  page-break-inside: avoid;
}
.qna-q {
  font-weight: 700;
  color: #0b1a33;
  font-size: 9pt;
  margin-bottom: 2px;
}
.qna-a {
  color: #334155;
  font-size: 8.7pt;
  margin: 0;
}
.pill-row {
  font-size: 8pt;
  color: #475569;
  margin: 3px 0 7px;
}
</style>
</head>
<body>
"""

parts = [
    head,
    '<div class="hero">',
    "<h1>CipherIQ — Technical &amp; Demo Walkthrough Guide</h1>",
    "<p>Complete 15-screen operational reference, under-the-hood architecture, and jury Q&amp;A prep &middot; Live edition (18 Dec 2026)</p>",
    "</div>",
    '<div class="box"><strong>What this guide covers:</strong> Each of the 15 application screens has two structured pages: <b>(1) Purpose, live screenshot, and step-by-step presenter script</b>, followed by <b>(2) Under-the-hood mechanics, exact technical vocabulary, and tough jury Q&amp;A answers</b>. All screenshots were captured live from <code>LIVE MODE</code> on <code>tenant-a</code>.</div>',
    "<h3>Five Architectural Invariants to Emphasize</h3>",
    _render_list([
        "Zero Central Plaintext & Private Keys: CipherIQ's backend never handles readable email bodies or private keys; Alice and Bob encrypt/decrypt exclusively inside local endpoint bridges.",
        "Fail-Closed Enforcement: Missing/revoked keys, policy check failures, tampered envelopes, and incomplete evidence block delivery or report 'Not enough evidence yet' rather than degrading silently.",
        "Honest Layer Separation: End-to-end message wrapping (`HYBRID_PQC_V1`) does not rewrite SMTP/IMAP transport posture; both are tracked and verified independently.",
        "Human-in-the-Loop Governance: 6-agent LangGraph runs can only propose SHA-256 hash-bound plans; separate `approver` and `operator` roles enforce Separation of Duties.",
        "Deterministic Rules + Secondary ML: Compliance comes from deterministic protocol rules (`tls_audit/rules.py`), while 4-view Isolation Forest (`iforest-v2`) flags behavioral anomalies without mutating posture scores."
    ]),
    "<h3>RBAC Role Reference (Important for Live Switching &amp; Jury Questions)</h3>",
    "<table><thead><tr><th style='width:14%'>Role</th><th style='width:43%'>Authorized Actions</th><th style='width:43%'>Enforced Restrictions (Server RBAC)</th></tr></thead><tbody>",
]
for r, allow, deny in RBAC_ROWS:
    parts.append(f"<tr><td><code>{escape(r)}</code></td><td>{escape(allow)}</td><td>{escape(deny)}</td></tr>")
parts.append("</tbody></table>")

parts.append("<h3>Contents (Screens 1–15)</h3><ol class='toc'>")
for s in SCREENS:
    parts.append(f"<li><b>{escape(s['title'])}</b> <code>{escape(s['route'])}</code></li>")
parts.append("</ol>")

# Page 2: Architecture + Crypto Stack Reference
parts += [
    '<section class="page-break">',
    "<h2>System Flow &amp; Cryptographic Stack Reference</h2>",
    "<p>Authorized capture or telemetry &rarr; deterministic rules &amp; 5-dimension posture &rarr; GraphRAG-assisted 6-agent investigation &rarr; SHA-256 plan-hash approval &rarr; idempotent execution &rarr; independent verification &rarr; signed forensic report. Separately, Alice wraps mail locally with <code>HYBRID_PQC_V1</code>, Postfix/Dovecot relay ciphertext, and Bob verifies locally.</p>",
    f'<figure class="shot arch"><img src="{ARCH_IMG.as_uri()}" alt="CipherIQ Architecture Diagram"><figcaption>System Architecture Reference &mdash; docs/architecture/diagrams/cipheriq-architecture.png</figcaption></figure>',
    "<h3>Core Cryptographic &amp; Engine Specifications</h3>",
    "<table><thead><tr><th style='width:24%'>Subsystem</th><th style='width:76%'>Exact Algorithms, Schemas &amp; Guardrails</th></tr></thead><tbody>",
    "<tr><td><strong>HYBRID_PQC_V1 Envelope</strong></td><td><code>ML-KEM-768</code> (FIPS 203) + ephemeral <code>X25519</code> &rarr; <code>HKDF-SHA256</code> (info: <code>CipherIQ-HYBRID_PQC_V1-AES256GCM-v1</code>) &rarr; <code>AES-256-GCM</code> with AAD &rarr; <code>ML-DSA-65</code> (FIPS 204) signature.</td></tr>",
    "<tr><td><strong>Key Directory &amp; PoP</strong></td><td>Canonical SHA-256 fingerprint over public bundle; <code>Ed25519</code> or <code>sha256:</code> Proof-of-Possession on enrollment &amp; rotation; monotonic <code>key_epoch</code>; HTTP 409 fail-closed revocation.</td></tr>",
    "<tr><td><strong>Risk Engine (M03)</strong></td><td><code>risk-weights-v1.0.0</code>: Message Quantum (35%), Transport (25%), Identity (15%), Integrity (15%), Key Mgmt (10%). 5 Critical Overrides force <code>Failed</code> if open.</td></tr>",
    "<tr><td><strong>GraphRAG &amp; Agents</strong></td><td>Neo4j tenant-scoped graph (<code>max_depth &le; 3</code>, <code>cap 150</code>, allowlisted Cypher templates only) + LangGraph 6-agent supervisor + WebSocket redacted feed + PostgreSQL persistence.</td></tr>",
    "<tr><td><strong>Anomaly ML (M04)</strong></td><td><code>iforest-v2</code> (<code>cipheriq-session-fs/2</code>): 4-view feature-bagged Isolation Forest (<code>timing</code>, <code>volume</code>, <code>protocol</code>, <code>context</code>; 23 features). Holdout: 91% recall, 3% FPR on known networks, PR-AUC 0.90.</td></tr>",
    "<tr><td><strong>Reporting &amp; Audit</strong></td><td>Immutable snapshot &rarr; canonical JSON, XSS-escaped HTML5, SSRF-hardened WeasyPrint 63.1 PDF (<code>blocked_url_fetcher</code>), SHA-256 Evidence Manifest, server-redacted <code>AuditLog</code>.</td></tr>",
    "</tbody></table>",
    "</section>",
]

# All 15 screens — 2 pages per screen
for idx, s in enumerate(SCREENS, 1):
    shot_uri = (SHOTS / s["shot"]).as_uri()
    # Page A: Operational overview + Screenshot + Demo Script
    parts += [
        '<section class="page-break">',
        '<div class="meta-bar">',
        f'<span class="badge">SCREEN {idx} / {len(SCREENS)}</span>',
        f'<code>{escape(s["route"])}</code>',
        f'<span><strong>Role(s):</strong> {escape(s["roles"])}</span>',
        "</div>",
        f"<h2>{escape(s['title'])}</h2>",
        f'<p class="pill-row"><strong>Primary API(s):</strong> <code>{escape(s["endpoints"])}</code></p>',
        "<h3>Purpose &amp; Security Value</h3>",
        f"<p>{_fmt(s['purpose'])}</p>",
        f'<figure class="shot"><img src="{shot_uri}" alt="{escape(s["title"])} screenshot"><figcaption>Live capture &mdash; {escape(s["title"])} ({escape(s["route"])}) &middot; LIVE MODE &middot; tenant-a</figcaption></figure>',
        "<h3>How to Present &amp; Walk Through This Screen</h3>",
        _render_numbered(s["walkthrough"]),
        "</section>",
    ]

    # Page B: Technical Deep Dive + Key Terms + Anticipated Jury Q&A
    term_rows = "".join(
        f"<tr><td style='width:24%'><strong>{escape(t)}</strong></td><td>{_fmt(d)}</td></tr>"
        for t, d in s["terms"]
    )
    qna_html = "".join(
        f'<div class="qna-card"><div class="qna-q">Q: {_fmt(q)}</div><p class="qna-a"><strong>A:</strong> {_fmt(a)}</p></div>'
        for q, a in s["qna"]
    )
    parts += [
        '<section class="page-break">',
        f'<div class="meta-bar"><span class="badge">SCREEN {idx} / {len(SCREENS)} &middot; TECHNICAL DEEP DIVE</span><code>{escape(s["route"])}</code><span>{escape(s["title"])}</span></div>',
        f"<h2>{escape(s['title'])} &mdash; How It Works Under the Hood</h2>",
        "<h3>Architecture, Algorithms &amp; Guardrails</h3>",
        _render_list(s["under_the_hood"]),
        "<h3>Key Technical Vocabulary</h3>",
        f'<table class="terms-grid"><tbody>{term_rows}</tbody></table>',
        "<h3>Anticipated Technical Jury Q&amp;A</h3>",
        qna_html,
        "</section>",
    ]

# Closing Page: Demo Runbook + Honest Limitations + File References
parts += [
    '<section class="page-break">',
    "<h2>Recommended 7-Step Live Jury Demonstration Sequence</h2>",
    _render_numbered([
        "Start on Overview (`/overview`) or Guided Demo (`/demo`): confirm `LIVE MODE`, `tenant-a`, and active signed-in role.",
        "Open Forensics (`/forensics`): show pre-loaded enterprise captures and optionally upload `cyber-range/captures/demo_live_04_hndl_bulk_harvest.pcap` live to demonstrate parser -> rules -> GraphRAG -> ML scoring.",
        "Open Findings (`/findings`) & Quantum Posture (`/quantum`): show `KEX_CLASSICAL` (HNDL), why Critical Policy Overrides keep Transport failed, and the dependency-ordered Migration Roadmap.",
        "Open GraphRAG (`/graph`) & Agents (`/agents`): query `RSA-2048` / `X25519` exposure paths, open a saved 6-agent investigation, and point out tool-budget bounds + redacted feed.",
        "Open Remediation (`/remediation`): inspect canonical SHA-256 `plan_hash`, switch to `approver` to approve by hash prefix, then switch to `operator` to execute and trigger verification.",
        "Open Secure Mail (`/mail`): show the local-security-boundary animation, send `HYBRID_PQC_V1` mail from Alice to Bob, open Bob's decrypted copy + mail server ciphertext proof, and test revoked/tamper hold.",
        "Wrap up via Settings & tools gear: show Anomaly ML (`/ml` 4-view behavioral signals rules missed), generate an executive PDF in Reports (`/reports` as `auditor`), and trace `correlation_id` in Admin (`/admin`)."
    ]),
    "<h2>Honest Scope &amp; Engineering Limitations</h2>",
    _render_list([
        "Email is the current end-to-end implemented vertical; broader API/service-mesh/VPN PQC enforcement and QKD integrations remain future phase scope.",
        "Observer delivery receipts are triggered explicitly in lab verification; without observer receipts, verification reports 'Not enough evidence yet' rather than guessing.",
        "ML metrics (`iforest-v2`: 91% recall, 3% known-network FPR, PR-AUC 0.90) are measured on the deterministic synthetic cyber-range dataset (`tests/benchmarks/`) and serve strictly as triage signals.",
        "No live external CA, cloud OAuth, or Kubernetes HA orchestration is required for the self-contained Docker Compose lab demo."
    ]),
    "<h2>Repository Quick-References</h2>",
    "<table><thead><tr><th style='width:32%'>Area</th><th style='width:68%'>Key Source Files</th></tr></thead><tbody>",
    "<tr><td>Frontend Shell &amp; Views</td><td><code>frontend/src/components/Layout.tsx</code>, <code>frontend/src/pages/*Page.tsx</code>, <code>frontend/src/lib/plainLanguage.ts</code></td></tr>",
    "<tr><td>Backend API &amp; Risk / ML</td><td><code>backend/app/api/routes/*.py</code>, <code>backend/app/tls_audit/rules.py</code>, <code>backend/app/risk_engine/scorer.py</code>, <code>backend/app/ml_engine/</code></td></tr>",
    "<tr><td>GraphRAG, Agents &amp; Reports</td><td><code>backend/app/knowledge/</code>, <code>backend/app/agents/</code>, <code>backend/app/policies/remediation.py</code>, <code>backend/app/reporting/renderers.py</code></td></tr>",
    "<tr><td>Endpoint PQC &amp; Seeding</td><td><code>endpoint/crypto_engine/envelope.py</code>, <code>endpoint/key_management/directory_client.py</code>, <code>scripts/seed_demo_tenant.py</code>, <code>cyber-range/captures/</code></td></tr>",
    "</tbody></table>",
    "</section></body></html>",
]

html_path = ROOT / "tmp" / "pdfs" / "cipheriq-user-guide.html"
html_path.write_text("".join(parts), encoding="utf-8")
print(f"Wrote {html_path} ({len(parts)} blocks)")
