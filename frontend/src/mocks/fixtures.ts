/**
 * SYNTHETIC MOCK FIXTURES — NOT LIVE EVIDENCE.
 *
 * Loaded only when VITE_USE_MOCKS != "false" (the UI shows a MOCK MODE banner). Shapes are typed
 * against the generated OpenAPI contract so drift breaks the build. Values model cyber-range
 * scenarios S01–S05 (docs/testing/cyber-range.md); hashes and keys are placeholders.
 */
import type { Schemas } from "@/api/client";
import { MOCK_SCOPE_ID } from "@/lib/constants";
import type { DemoTenant } from "@/stores/authStore";

export { MOCK_SCOPE_ID };

type Asset = Schemas["AssetSummary"];
type Capture = Schemas["CaptureResponse"];
type Session = Schemas["SessionDetail"];
type Finding = Schemas["FindingResponse"];
type Identity = Schemas["IdentityPublicBundleResponse"];
type Policy = Schemas["PolicyResponse"];

export interface TenantFixtures {
  assets: Asset[];
  captures: Capture[];
  sessions: Session[];
  findings: Finding[];
  identities: Identity[];
  policies: Policy[];
  posture: Schemas["RiskPostureResponse"];
  readiness: Schemas["QuantumReadinessResponse"];
  graph: Record<string, Schemas["GraphQueryResponse"]>;
  citations: Schemas["KnowledgeCitation"][];
}


const id = (prefix: string, n: number) =>
  `${prefix}-0000-4000-8000-${n.toString().padStart(12, "0")}`;
const hash = (seed: string) => seed.repeat(Math.ceil(64 / seed.length)).slice(0, 64);
const at = (minute: number) => new Date(Date.UTC(2026, 11, 17, 15, minute, 0)).toISOString();

// ---- Assets -------------------------------------------------------------------------------
const MX1 = id("a55e7000", 1);
const SUBMIT = id("a55e7000", 2);
const IMAP = id("a55e7000", 3);

const assetsA: Asset[] = [
  { id: MX1, kind: "mail_server", hostname: "mx1.lab.cipheriq.test", criticality: "high", confidentiality_years: 10, created_at: at(0) },
  { id: SUBMIT, kind: "mail_server", hostname: "submit.lab.cipheriq.test", criticality: "high", confidentiality_years: 10, created_at: at(0) },
  { id: IMAP, kind: "mail_server", hostname: "imap.lab.cipheriq.test", criticality: "medium", confidentiality_years: 5, created_at: at(0) },
];

// ---- Captures (one per scenario) -----------------------------------------------------------
const SCENARIOS = [
  { key: "S01", file: "s01_tls13_classical_kex.pcapng", seed: "a1" },
  { key: "S02", file: "s02_smtp_plaintext.pcapng", seed: "b2" },
  { key: "S03", file: "s03_tls10_deprecated.pcapng", seed: "c3" },
  { key: "S04", file: "s04_missing_starttls.pcapng", seed: "d4" },
  { key: "S05", file: "s05_untrusted_cert.pcapng", seed: "e5" },
] as const;

const capId = (i: number) => id("ca970000", i + 1);

const capturesA: Capture[] = SCENARIOS.map((s, i) => ({
  id: capId(i),
  scope_id: MOCK_SCOPE_ID,
  filename: s.file,
  sha256: hash(s.seed),
  size_bytes: 48_000 + i * 7_351,
  status: "completed",
  visibility: i === 0 ? "partial" : "full",
  created_at: at(5 + i),
}));

// ---- Sessions ----------------------------------------------------------------------------
// null in tls_fields = not observable in this capture; the UI must render it as "Unknown".
const sessionsA: Session[] = [
  {
    id: id("5e550000", 1), capture_id: capId(0), asset_id: MX1, stream_id: "tcp.stream eq 0",
    src_ip: "10.77.0.10", dst_ip: "10.77.0.25", dst_port: 25, protocol: "SMTP+STARTTLS",
    visibility: "partial", observed_at: at(10),
    tls_fields: {
      starttls_offered: true, starttls_completed: true, tls_version: "TLS 1.3",
      cipher_suite: "TLS_AES_256_GCM_SHA384", negotiated_group: "x25519",
      key_exchange_class: "classical", forward_secrecy: true,
      certificate_subject: null, certificate_chain_valid: null,
    },
    evidence_locators: [`capture:${hash("a1")}#frames=1-14`, `capture:${hash("a1")}#frame=9(ServerHello)`],
  },
  {
    id: id("5e550000", 2), capture_id: capId(1), asset_id: MX1, stream_id: "tcp.stream eq 0",
    src_ip: "10.77.0.11", dst_ip: "10.77.0.25", dst_port: 25, protocol: "SMTP",
    visibility: "full", observed_at: at(11),
    tls_fields: {
      starttls_offered: false, starttls_completed: false, tls_version: null,
      cipher_suite: null, negotiated_group: null, key_exchange_class: "none", forward_secrecy: false,
      certificate_subject: null, certificate_chain_valid: null,
    },
    evidence_locators: [`capture:${hash("b2")}#frames=1-22`],
  },
  {
    id: id("5e550000", 3), capture_id: capId(2), asset_id: SUBMIT, stream_id: "tcp.stream eq 0",
    src_ip: "10.77.0.12", dst_ip: "10.77.0.26", dst_port: 465, protocol: "SMTPS",
    visibility: "full", observed_at: at(12),
    tls_fields: {
      starttls_offered: null, starttls_completed: null, tls_version: "TLS 1.0",
      cipher_suite: "TLS_RSA_WITH_AES_128_CBC_SHA", negotiated_group: null,
      key_exchange_class: "classical", forward_secrecy: false,
      certificate_subject: "CN=submit.lab.cipheriq.test", certificate_chain_valid: true,
    },
    evidence_locators: [`capture:${hash("c3")}#frames=1-11`],
  },
  {
    id: id("5e550000", 4), capture_id: capId(3), asset_id: SUBMIT, stream_id: "tcp.stream eq 0",
    src_ip: "10.77.0.13", dst_ip: "10.77.0.26", dst_port: 587, protocol: "SMTP",
    visibility: "full", observed_at: at(13),
    tls_fields: {
      starttls_offered: false, starttls_completed: false, tls_version: null,
      cipher_suite: null, negotiated_group: null, key_exchange_class: "none", forward_secrecy: false,
      certificate_subject: null, certificate_chain_valid: null,
    },
    evidence_locators: [`capture:${hash("d4")}#frames=1-9(EHLO without 250-STARTTLS)`],
  },
  {
    id: id("5e550000", 5), capture_id: capId(4), asset_id: IMAP, stream_id: "tcp.stream eq 0",
    src_ip: "10.77.0.14", dst_ip: "10.77.0.27", dst_port: 993, protocol: "IMAPS",
    visibility: "full", observed_at: at(14),
    tls_fields: {
      starttls_offered: null, starttls_completed: null, tls_version: "TLS 1.2",
      cipher_suite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", negotiated_group: "secp256r1",
      key_exchange_class: "classical", forward_secrecy: true,
      certificate_subject: "CN=imap.lab.cipheriq.test", certificate_chain_valid: false,
    },
    evidence_locators: [`capture:${hash("e5")}#frame=6(Certificate)`],
  },
];

// ---- Findings (rule IDs from docs/specs/forensics.md) -------------------------------------
const finding = (
  n: number, sessionIdx: number, rule_id: string, category: string, severity: string,
  confidence: number, extra: Partial<Finding> = {},
): Finding => ({
  id: id("f1d10000", n),
  asset_id: sessionsA[sessionIdx].asset_id ?? null,
  session_id: sessionsA[sessionIdx].id,
  rule_id, rule_version: "1.0.0", category, severity, status: "open",
  observed_at: sessionsA[sessionIdx].observed_at,
  evidence_ids: sessionsA[sessionIdx].evidence_locators ?? [],
  confidence, visibility: sessionsA[sessionIdx].visibility,
  recommendation_ids: [], unknown_reason: null, ...extra,
});

const findingsA: Finding[] = [
  finding(1, 0, "KEX_CLASSICAL", "quantum_exposure", "high", 0.95, { recommendation_ids: ["REC-HYBRID-PQC-V1", "REC-HYBRID-TLS-WATCH"] }),
  finding(2, 0, "OBSERVABILITY_GAP", "observability", "info", 1.0, {
    unknown_reason: "TLS 1.3 encrypts the certificate; chain validity cannot be observed passively.",
  }),
  finding(3, 1, "MAIL_PLAINTEXT", "transport", "critical", 1.0, { recommendation_ids: ["REC-REQUIRE-STARTTLS"] }),
  finding(4, 2, "TLS_DEPRECATED", "transport", "high", 1.0, { recommendation_ids: ["REC-TLS12-MIN"] }),
  finding(5, 2, "KEX_NO_FS", "transport", "medium", 0.9),
  finding(6, 3, "UPGRADE_MISSING", "transport", "high", 0.85, {
    recommendation_ids: ["REC-REQUIRE-STARTTLS"],
    unknown_reason: "No baseline capture; a downgrade cannot be distinguished from STARTTLS never being configured.",
  }),
  finding(7, 4, "CERT_INVALID", "identity", "medium", 0.9, { recommendation_ids: ["REC-TRUSTED-CA"] }),
  finding(8, 4, "KEX_CLASSICAL", "quantum_exposure", "high", 0.95, { recommendation_ids: ["REC-HYBRID-PQC-V1"] }),
];

// ---- Risk posture (docs/specs/risk.md: null score + 0 coverage when nothing observed) ------
const postureA: Schemas["RiskPostureResponse"] = {
  assessment_id: id("a55e5500", 1),
  assessed_at: at(20),
  overall_status: "partial",
  coverage_ratio: 0.42,
  critical_overrides: ["MAIL_PLAINTEXT"],
  dimensions: [
    { dimension: "transport", score: 35, status: "failed", coverage_ratio: 0.9, unknown_fields: ["certificate_chain_valid (S01)"] },
    { dimension: "message_quantum_resistance", score: 0, status: "failed", coverage_ratio: 1.0, unknown_fields: [] },
    { dimension: "identity_assurance", score: null, status: "unknown", coverage_ratio: 0, unknown_fields: ["certificate_chain_valid", "recipient_key_binding"] },
    { dimension: "message_integrity", score: null, status: "unknown", coverage_ratio: 0, unknown_fields: ["message_signature"] },
    { dimension: "key_management", score: null, status: "unknown", coverage_ratio: 0, unknown_fields: ["key_rotation_epoch", "revocation_checks"] },
  ],
};

const readinessA: Schemas["QuantumReadinessResponse"] = {
  assessed_at: at(20),
  hndl_exposure_status: "exposed",
  confidentiality_horizon_years: 10,
  dependencies: [
    "mx1.lab.cipheriq.test: X25519 key establishment (classical) on SMTP+STARTTLS",
    "imap.lab.cipheriq.test: secp256r1 ECDHE (classical) on IMAPS",
    "No message-level PQC envelope observed on any session",
  ],
  roadmap: [
    { phase: "P0", title: "Fix transport hygiene (STARTTLS required, TLS ≥ 1.2, trusted certificates)", priority: "critical", target_controls: ["MAIL_PLAINTEXT", "UPGRADE_MISSING", "TLS_DEPRECATED", "CERT_INVALID"] },
    { phase: "P1", title: "Enable message-level HYBRID_PQC_V1 (ML-KEM-768 + X25519, ML-DSA-65)", priority: "high", target_controls: ["KEX_CLASSICAL"] },
    { phase: "P2", title: "Adopt hybrid TLS key exchange (X25519MLKEM768) when MTA support is available", priority: "medium", target_controls: ["KEX_CLASSICAL"] },
    { phase: "P3", title: "Key rotation, revocation and continuous verification", priority: "medium", target_controls: ["key_management"] },
  ],
};

// ---- GraphRAG -----------------------------------------------------------------------------
const graphA: Record<string, Schemas["GraphQueryResponse"]> = {
  asset_exposure_paths: {
    nodes: [
      { id: `asset:${MX1}`, labels: ["Asset"], properties: { name: "mx1.lab.cipheriq.test", criticality: "high" } },
      { id: `session:${sessionsA[0].id}`, labels: ["NetworkSession"], properties: { name: "S01 SMTP+STARTTLS", tls_version: "TLS 1.3" } },
      { id: `session:${sessionsA[1].id}`, labels: ["NetworkSession"], properties: { name: "S02 SMTP plaintext" } },
      { id: "alg:X25519", labels: ["CryptoAlgorithm"], properties: { name: "X25519", class: "classical" } },
      { id: "alg:ML-KEM-768", labels: ["CryptoAlgorithm"], properties: { name: "ML-KEM-768", class: "post-quantum" } },
      { id: "std:FIPS-203", labels: ["Standard"], properties: { name: "NIST FIPS 203 (ML-KEM)" } },
      { id: "std:RFC-8446", labels: ["Standard"], properties: { name: "RFC 8446 (TLS 1.3)" } },
      { id: "vuln:HNDL-ECDH", labels: ["Vulnerability"], properties: { name: "Harvest-now-decrypt-later exposure of ECDH key establishment" } },
    ],
    edges: [
      { source: `asset:${MX1}`, target: `session:${sessionsA[0].id}`, relationship: "HANDLES", properties: {} },
      { source: `asset:${MX1}`, target: `session:${sessionsA[1].id}`, relationship: "HANDLES", properties: {} },
      { source: `session:${sessionsA[0].id}`, target: "alg:X25519", relationship: "NEGOTIATES", properties: {} },
      { source: "alg:X25519", target: "vuln:HNDL-ECDH", relationship: "AFFECTED_BY", properties: {} },
      { source: "alg:X25519", target: "alg:ML-KEM-768", relationship: "MIGRATES_TO", properties: {} },
      { source: "alg:ML-KEM-768", target: "std:FIPS-203", relationship: "DEFINED_BY", properties: {} },
      { source: "alg:X25519", target: "std:RFC-8446", relationship: "DEFINED_BY", properties: {} },
    ],
    evidence_refs: [...(sessionsA[0].evidence_locators ?? []), "kb:FIPS-203#sec-1", "kb:RFC-8446#sec-4.2.7"],
  },
  algorithm_standards: {
    nodes: [
      { id: "alg:X25519", labels: ["CryptoAlgorithm"], properties: { name: "X25519", class: "classical" } },
      { id: "alg:ML-KEM-768", labels: ["CryptoAlgorithm"], properties: { name: "ML-KEM-768", class: "post-quantum" } },
      { id: "std:FIPS-203", labels: ["Standard"], properties: { name: "NIST FIPS 203 (ML-KEM)" } },
      { id: "std:RFC-7748", labels: ["Standard"], properties: { name: "RFC 7748 (X25519/X448)" } },
      { id: "vuln:HNDL-ECDH", labels: ["Vulnerability"], properties: { name: "Harvest-now-decrypt-later exposure of ECDH key establishment" } },
    ],
    edges: [
      { source: "alg:X25519", target: "std:RFC-7748", relationship: "DEFINED_BY", properties: {} },
      { source: "alg:X25519", target: "vuln:HNDL-ECDH", relationship: "AFFECTED_BY", properties: {} },
      { source: "alg:X25519", target: "alg:ML-KEM-768", relationship: "MIGRATES_TO", properties: {} },
      { source: "alg:ML-KEM-768", target: "std:FIPS-203", relationship: "DEFINED_BY", properties: {} },
    ],
    evidence_refs: ["kb:RFC-7748#sec-5", "kb:FIPS-203#sec-1"],
  },
  finding_evidence: {
    nodes: [
      { id: `finding:${id("f1d10000", 1)}`, labels: ["Finding"], properties: { name: "KEX_CLASSICAL (high)", rule_version: "1.0.0" } },
      { id: `session:${sessionsA[0].id}`, labels: ["NetworkSession"], properties: { name: "S01 SMTP+STARTTLS", tls_version: "TLS 1.3" } },
      { id: `asset:${MX1}`, labels: ["Asset"], properties: { name: "mx1.lab.cipheriq.test", criticality: "high" } },
      { id: "alg:X25519", labels: ["CryptoAlgorithm"], properties: { name: "X25519", class: "classical" } },
      { id: "std:FIPS-203", labels: ["Standard"], properties: { name: "NIST FIPS 203 (ML-KEM)" } },
    ],
    edges: [
      { source: `finding:${id("f1d10000", 1)}`, target: `session:${sessionsA[0].id}`, relationship: "OBSERVED_IN", properties: {} },
      { source: `asset:${MX1}`, target: `session:${sessionsA[0].id}`, relationship: "HANDLES", properties: {} },
      { source: `session:${sessionsA[0].id}`, target: "alg:X25519", relationship: "NEGOTIATES", properties: {} },
      { source: `finding:${id("f1d10000", 1)}`, target: "std:FIPS-203", relationship: "CITES", properties: {} },
    ],
    evidence_refs: [...(sessionsA[0].evidence_locators ?? []), "kb:FIPS-203#sec-1"],
  },
};

const citationsA: Schemas["KnowledgeCitation"][] = [
  { doc_id: "FIPS-203", title: "NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard", section: "1. Introduction", score: 0.91, excerpt: "Specifies ML-KEM, a key-encapsulation mechanism believed secure against adversaries with quantum computers." },
  { doc_id: "RFC-8446", title: "RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3", section: "4.2.7 Supported Groups", score: 0.84, excerpt: "Named groups such as x25519 are classical (EC)DHE groups used for key establishment." },
  { doc_id: "RFC-3207", title: "RFC 3207: SMTP Service Extension for Secure SMTP over TLS", section: "4. The STARTTLS Keyword", score: 0.72, excerpt: "A server advertises STARTTLS in the EHLO response; absence leaves the session in plaintext." },
];

// ---- Key directory & policies ---------------------------------------------------------------
const bundle = (who: string) => ({
  profile: "HYBRID_PQC_V1",
  kem: "ML-KEM-768+X25519",
  sig: "ML-DSA-65",
  kem_public_key: `SYNTHETIC-${who}-KEM-PUBLIC`,
  sig_public_key: `SYNTHETIC-${who}-SIG-PUBLIC`,
});

const identitiesA: Identity[] = [
  { id: id("1d000000", 1), email: "alice@lab.cipheriq.test", profile: "HYBRID_PQC_V1", fingerprint: "SHA256:" + hash("a1ce").slice(0, 43), public_bundle: bundle("alice"), key_epoch: 2, status: "active", created_at: at(1) },
  { id: id("1d000000", 2), email: "bob@lab.cipheriq.test", profile: "HYBRID_PQC_V1", fingerprint: "SHA256:" + hash("b0b").slice(0, 43), public_bundle: bundle("bob"), key_epoch: 1, status: "active", created_at: at(1) },
  { id: id("1d000000", 3), email: "carol@lab.cipheriq.test", profile: "HYBRID_PQC_V1", fingerprint: "SHA256:" + hash("ca401").slice(0, 43), public_bundle: bundle("carol"), key_epoch: 1, status: "revoked", created_at: at(1) },
];

const policiesA: Policy[] = [
  { id: id("90110000", 1), name: "Require STARTTLS on all SMTP relays", subject: "transport", version: 3, status: "active", conditions: { min_tls_version: "1.2", require_starttls: true }, created_at: at(2) },
  { id: id("90110000", 2), name: "Require HYBRID_PQC_V1 for confidential mail", subject: "message_protection", version: 1, status: "draft", conditions: { profile: "HYBRID_PQC_V1", on_incompatible_recipient: "hold" }, created_at: at(3) },
];

// ---- Tenant B: intentionally almost empty (tenant isolation + empty states) ----------------
const tenantB: TenantFixtures = {
  assets: [{ id: id("a55e7000", 900), kind: "mail_server", hostname: "mx.tenant-b.lab.test", criticality: "low", confidentiality_years: 1, created_at: at(0) }],
  captures: [], sessions: [], findings: [], identities: [], policies: [],
  posture: {
    assessment_id: null, assessed_at: at(20), overall_status: "unknown", coverage_ratio: 0, critical_overrides: [],
    dimensions: ["transport", "message_quantum_resistance", "identity_assurance", "message_integrity", "key_management"].map(
      (dimension) => ({ dimension, score: null, status: "unknown", coverage_ratio: 0, unknown_fields: ["no_observations"] }),
    ),
  },
  readiness: { assessed_at: at(20), hndl_exposure_status: "unknown", confidentiality_horizon_years: null, dependencies: [], roadmap: [] },
  graph: {}, citations: [],
};

const tenantA: TenantFixtures = {
  assets: assetsA, captures: capturesA, sessions: sessionsA, findings: findingsA,
  identities: identitiesA, policies: policiesA, posture: postureA, readiness: readinessA,
  graph: graphA, citations: citationsA,
};

/** Fresh deep copy per call so mutations in one test or session never leak into another. */
export function createFixtures(): Record<DemoTenant, TenantFixtures> {
  return structuredClone({ "tenant-a": tenantA, "tenant-b": tenantB });
}
