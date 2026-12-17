"""Local hash-addressed ObjectStore implementation for 20h sprint velocity."""

import hashlib
import re
from pathlib import Path
from uuid import UUID

from app.core.errors import AppError
from app.core.interfaces import ObjectStore, StoredObject

_SAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")


class LocalObjectStore(ObjectStore):
    """Stores artifacts on a shared volume under tenant-prefixed hash keys."""

    def __init__(self, root_dir: str | Path) -> None:
        self.root = Path(root_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _sanitize(self, value: str) -> str:
        cleaned = _SAFE_SEGMENT.sub("_", value.strip())
        return cleaned[:80] or "artifact"

    def _resolve_key(self, tenant_id: UUID, object_key: str) -> Path:
        expected_prefix = f"{tenant_id}/"
        if not object_key.startswith(expected_prefix) or ".." in object_key:
            raise AppError(
                status_code=403,
                code="TENANT_OBJECT_DENIED",
                message="Object key does not belong to authenticated tenant",
            )
        target = (self.root / object_key).resolve()
        if not target.is_relative_to(self.root):
            raise AppError(
                status_code=403,
                code="INVALID_OBJECT_PATH",
                message="Invalid object path",
            )
        return target

    def put_bytes(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
        filename: str,
        data: bytes,
    ) -> StoredObject:
        digest = hashlib.sha256(data).hexdigest()
        safe_ns = self._sanitize(namespace)
        safe_name = self._sanitize(filename)
        object_key = f"{tenant_id}/{safe_ns}/{digest[:16]}_{safe_name}"
        target = self._resolve_key(tenant_id, object_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return StoredObject(object_key=object_key, sha256=digest, size_bytes=len(data))

    def get_bytes(self, *, tenant_id: UUID, object_key: str) -> bytes:
        target = self._resolve_key(tenant_id, object_key)
        if not target.is_file():
            raise AppError(
                status_code=404,
                code="OBJECT_NOT_FOUND",
                message="Requested artifact was not found",
            )
        return target.read_bytes()

    def verify_digest(self, *, tenant_id: UUID, object_key: str, expected_sha256: str) -> bool:
        data = self.get_bytes(tenant_id=tenant_id, object_key=object_key)
        return hashlib.sha256(data).hexdigest() == expected_sha256.lower()
