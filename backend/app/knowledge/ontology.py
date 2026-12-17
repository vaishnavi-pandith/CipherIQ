"""GraphRAG ontology, Neo4j 5 constraints/indexes, and deterministic rule-to-knowledge links."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.integrations.neo4j_client import Neo4jClient

TENANT_SCOPED_LABELS: frozenset[str] = frozenset(
    {
        "Organization",
        "Asset",
        "NetworkSession",
        "Certificate",
        "Identity",
        "SecurityPolicy",
        "Finding",
        "Evidence",
        "AgentRun",
    }
)

PUBLIC_LABELS: frozenset[str] = frozenset(
    {
        "Protocol",
        "CryptoAlgorithm",
        "CipherSuite",
        "Vulnerability",
        "Threat",
        "AttackTechnique",
        "Standard",
        "Document",
        "Chunk",
        "Remediation",
    }
)

ALLOWED_NODE_LABELS: frozenset[str] = TENANT_SCOPED_LABELS | PUBLIC_LABELS

ALLOWED_RELATIONSHIPS: frozenset[str] = frozenset(
    {
        "OWNS",
        "HANDLES",
        "USES_PROTOCOL",
        "NEGOTIATES",
        "OFFERS",
        "HAS_CERTIFICATE",
        "HAS_FINDING",
        "SUPPORTED_BY",
        "VULNERABLE_TO",
        "STANDARDIZED_BY",
        "MITIGATED_BY",
        "REQUIRES",
        "SUPPORTS",
        "INVESTIGATES",
        "VERIFIED_BY",
        "CONTAINS",
        "CITES",
        "SUPERSEDES",
    }
)

# Deterministic mapping from M01/M02 forensic rule IDs to canonical public knowledge nodes.
RULE_TO_SECURITY_LINKS: dict[str, dict[str, list[str]]] = {
    "KEX_CLASSICAL": {
        "threats": ["HNDL-THREAT-001"],
        "standards": ["NIST-FIPS-203", "NIST-FIPS-204", "RFC-8446"],
        "remediations": ["REM-HYBRID-PQC-V1"],
    },
    "TLS_DEPRECATED": {
        "threats": ["CWE-327"],
        "standards": ["RFC-8996", "RFC-8446"],
        "remediations": ["REM-UPGRADE-TLS13"],
    },
    "TLS_WEAK_CIPHER": {
        "threats": ["CWE-327"],
        "standards": ["RFC-8446"],
        "remediations": ["REM-UPGRADE-TLS13"],
    },
    "MAIL_PLAINTEXT": {
        "threats": ["CWE-319"],
        "standards": ["RFC-3207", "RFC-5321"],
        "remediations": ["REM-ENFORCE-STARTTLS", "REM-HYBRID-PQC-V1"],
    },
    "UPGRADE_MISSING": {
        "threats": ["CWE-319", "CVE-2023-48795"],
        "standards": ["RFC-3207"],
        "remediations": ["REM-ENFORCE-STARTTLS"],
    },
    "CERT_INVALID": {
        "threats": ["CWE-295"],
        "standards": ["RFC-8446"],
        "remediations": ["REM-FIX-CERT-TRUST"],
    },
    "KEX_NO_FS": {
        "threats": ["CWE-327", "HNDL-THREAT-001"],
        "standards": ["RFC-8446", "NIST-FIPS-203"],
        "remediations": ["REM-UPGRADE-TLS13", "REM-HYBRID-PQC-V1"],
    },
    "HYBRID_KEX_OBSERVED": {
        "threats": [],
        "standards": ["NIST-FIPS-203", "RFC-8446"],
        "remediations": [],
    },
    "OBSERVABILITY_GAP": {
        "threats": [],
        "standards": ["RFC-8446"],
        "remediations": [],
    },
}

NEO4J_CONSTRAINTS_AND_INDEXES: list[str] = [
    # Canonical public knowledge constraints
    "CREATE CONSTRAINT crypto_alg_canonical IF NOT EXISTS FOR (n:CryptoAlgorithm) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT protocol_canonical IF NOT EXISTS FOR (n:Protocol) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT cipher_canonical IF NOT EXISTS FOR (n:CipherSuite) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT standard_canonical IF NOT EXISTS FOR (n:Standard) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT vuln_canonical IF NOT EXISTS FOR (n:Vulnerability) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT threat_canonical IF NOT EXISTS FOR (n:Threat) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT attack_canonical IF NOT EXISTS FOR (n:AttackTechnique) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT remediation_canonical IF NOT EXISTS FOR (n:Remediation) REQUIRE n.canonical_id IS UNIQUE",
    "CREATE CONSTRAINT doc_id_unique IF NOT EXISTS FOR (n:Document) REQUIRE n.doc_id IS UNIQUE",
    "CREATE CONSTRAINT chunk_id_unique IF NOT EXISTS FOR (n:Chunk) REQUIRE n.chunk_id IS UNIQUE",
    # Tenant-scoped infrastructure constraints (composite key prevents cross-tenant collisions)
    "CREATE CONSTRAINT org_node_key IF NOT EXISTS FOR (n:Organization) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT asset_node_key IF NOT EXISTS FOR (n:Asset) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT session_node_key IF NOT EXISTS FOR (n:NetworkSession) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT cert_node_key IF NOT EXISTS FOR (n:Certificate) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT identity_node_key IF NOT EXISTS FOR (n:Identity) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT policy_node_key IF NOT EXISTS FOR (n:SecurityPolicy) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT finding_node_key IF NOT EXISTS FOR (n:Finding) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT evidence_node_key IF NOT EXISTS FOR (n:Evidence) REQUIRE n.node_key IS UNIQUE",
    "CREATE CONSTRAINT agent_run_node_key IF NOT EXISTS FOR (n:AgentRun) REQUIRE n.node_key IS UNIQUE",
    # Tenant lookup indexes
    "CREATE INDEX asset_tenant_idx IF NOT EXISTS FOR (n:Asset) ON (n.tenant_id, n.id)",
    "CREATE INDEX session_tenant_idx IF NOT EXISTS FOR (n:NetworkSession) ON (n.tenant_id, n.id)",
    "CREATE INDEX finding_tenant_idx IF NOT EXISTS FOR (n:Finding) ON (n.tenant_id, n.id)",
    "CREATE INDEX identity_tenant_idx IF NOT EXISTS FOR (n:Identity) ON (n.tenant_id, n.id)",
    "CREATE INDEX policy_tenant_idx IF NOT EXISTS FOR (n:SecurityPolicy) ON (n.tenant_id, n.id)",
    "CREATE INDEX evidence_tenant_idx IF NOT EXISTS FOR (n:Evidence) ON (n.tenant_id, n.id)",
    # Native Neo4j 5 full-text indexes
    (
        "CREATE FULLTEXT INDEX kb_chunk_fulltext IF NOT EXISTS "
        "FOR (c:Chunk) ON EACH [c.text, c.title, c.section, c.keywords]"
    ),
    (
        "CREATE FULLTEXT INDEX kb_entity_fulltext IF NOT EXISTS "
        "FOR (n:CryptoAlgorithm|Standard|Vulnerability|Threat|Remediation|Protocol) "
        "ON EACH [n.canonical_id, n.name, n.description]"
    ),
    # Native Neo4j 5 vector index (384-dim cosine)
    (
        "CREATE VECTOR INDEX kb_chunk_embedding IF NOT EXISTS "
        "FOR (c:Chunk) ON (c.embedding) "
        "OPTIONS {indexConfig: {`vector.dimensions`: 384, `vector.similarity_function`: 'cosine'}}"
    ),
]


def ensure_neo4j_schema(client: Neo4jClient) -> int:
    """Apply all Neo4j constraints, full-text indexes, and vector index idempotently."""
    applied = 0
    for stmt in NEO4J_CONSTRAINTS_AND_INDEXES:
        client.execute_write(stmt)
        applied += 1
    return applied
