"""Frozen cross-module service Protocol interfaces for Sprint 0 contract freeze."""

from dataclasses import dataclass
from typing import Any, Protocol
from uuid import UUID


@dataclass(frozen=True)
class StoredObject:
    """Reference to an immutable content-addressed artifact."""

    object_key: str
    sha256: str
    size_bytes: int


class ObjectStore(Protocol):
    """Hash-addressed artifact storage behind a replaceable backend."""

    def put_bytes(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
        filename: str,
        data: bytes,
    ) -> StoredObject:
        """Persist bytes under a tenant-prefixed key and return SHA-256 metadata."""
        ...

    def get_bytes(self, *, tenant_id: UUID, object_key: str) -> bytes:
        """Retrieve bytes after enforcing tenant prefix and integrity hash check."""
        ...

    def verify_digest(self, *, tenant_id: UUID, object_key: str, expected_sha256: str) -> bool:
        """Verify stored object digest matches expected SHA-256 hex string."""
        ...


class ForensicsService(Protocol):
    """Deterministic packet/TLS audit service contract (M01-M02)."""

    def ingest_capture(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        filename: str,
        data: bytes,
        actor_id: str,
    ) -> UUID:
        """Validate, store, and enqueue capture analysis, returning capture_id."""
        ...

    def run_active_probe(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        asset_ids: list[UUID],
        profile: str,
    ) -> UUID:
        """Run authorized active TLS/STARTTLS probe and return job_id."""
        ...


class RiskService(Protocol):
    """Five-dimension quantum readiness & HNDL scoring contract (M03)."""

    def assess_posture(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Compute current 5-dimension posture with explicit unknown coverage."""
        ...


class MLAnomalyService(Protocol):
    """Session anomaly scoring service contract (M04)."""

    def score_session(self, *, tenant_id: UUID, session_id: UUID) -> dict[str, Any]:
        """Return bounded anomaly score and top contributing session features."""
        ...


class GraphRAGService(Protocol):
    """Tenant-scoped Neo4j hybrid retrieval service contract (M08)."""

    def run_template_query(
        self,
        *,
        tenant_id: UUID,
        template_id: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute a bounded pre-approved Cypher template."""
        ...

    def search_knowledge(
        self,
        *,
        tenant_id: UUID,
        query: str,
        filters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute hybrid vector + full-text + bounded graph search with citations."""
        ...


class PolicyService(Protocol):
    """Deny-wins policy and canonical plan-hash approval contract (M10)."""

    def compute_plan_hash(self, *, plan_payload: dict[str, Any]) -> str:
        """Return deterministic SHA-256 hash of canonical remediation plan JSON."""
        ...

    def authorize_execution(
        self,
        *,
        tenant_id: UUID,
        plan_id: UUID,
        plan_hash: str,
        approval_id: UUID,
        actor_id: str,
    ) -> bool:
        """Validate RBAC, policy rules, expiry, and exact plan_hash match."""
        ...


class VerificationService(Protocol):
    """Independent before/after verification contract (M11)."""

    def verify_action(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        actor_id: str,
    ) -> UUID:
        """Independently re-probe transport and inspect endpoint metadata receipts."""
        ...
