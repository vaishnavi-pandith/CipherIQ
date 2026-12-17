"""Versioned model registry with integrity pinning and tenant-scoped rollback.

* Artifacts live next to the code (``models/*.json``) and are pinned by SHA-256 in
  ``models/registry.json``; a tampered or schema-incompatible artifact is refused and the
  API answers ``model_unavailable`` instead of scoring with something unverified.
* Which version a tenant uses is a small JSON pointer under the object store, so an
  admin can roll back (or forward) without a deploy. Only registered versions can be
  activated; retraining happens offline (``backend/ml_training``) and lands by review.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any
from uuid import UUID

from app.core.config import get_settings
from app.core.errors import AppError
from app.ml_engine.model import LoadedModel, parse_artifact

MODELS_DIR = Path(__file__).resolve().parent / "models"
REGISTRY_FORMAT = "cipheriq-model-registry/1"


class ModelRegistry:
    def __init__(self, models_dir: Path | None = None, state_dir: Path | None = None) -> None:
        self.models_dir = models_dir or MODELS_DIR
        self._state_dir = state_dir
        self._cache: dict[tuple[str, str], LoadedModel] = {}
        self._lock = threading.Lock()

    @property
    def state_dir(self) -> Path:
        if self._state_dir is None:
            self._state_dir = Path(get_settings().object_store_dir) / "ml"
        return self._state_dir

    def manifest(self) -> dict[str, Any]:
        path = self.models_dir / "registry.json"
        if not path.exists():
            return {"format": REGISTRY_FORMAT, "default_active": None, "models": []}
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("format") != REGISTRY_FORMAT:
            raise AppError(status_code=500, code="MODEL_REGISTRY_INVALID", message="Unsupported registry format")
        return data

    def entry(self, version: str) -> dict[str, Any] | None:
        return next((m for m in self.manifest().get("models", []) if m.get("version") == version), None)

    def load(self, version: str) -> LoadedModel:
        entry = self.entry(version)
        if entry is None:
            raise AppError(status_code=404, code="MODEL_NOT_FOUND", message=f"Model {version} is not registered")
        key = (version, str(entry["sha256"]))
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                return cached
        file_path = (self.models_dir / str(entry["file"])).resolve()
        if file_path.parent != self.models_dir.resolve():
            raise AppError(status_code=500, code="MODEL_REGISTRY_INVALID", message="Artifact path escapes models dir")
        try:
            model = parse_artifact(file_path.read_bytes(), expected_sha256=str(entry["sha256"]), version=version)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise AppError(
                status_code=503,
                code="MODEL_UNAVAILABLE",
                message=f"Model {version} could not be loaded safely: {str(exc)[:160]}",
            ) from exc
        with self._lock:
            self._cache[key] = model
        return model

    def _state_path(self, tenant_id: UUID) -> Path:
        return self.state_dir / f"active-{tenant_id}.json"

    def active_state(self, tenant_id: UUID) -> dict[str, Any]:
        path = self._state_path(tenant_id)
        if path.exists():
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
                if self.entry(str(state.get("version"))) is not None:
                    return state
            except (OSError, ValueError):
                pass
        return {
            "version": self.manifest().get("default_active"),
            "activated_by": None,
            "activated_at": None,
            "reason": "registry default",
            "previous_version": None,
        }

    def active_version(self, tenant_id: UUID) -> str:
        version = self.active_state(tenant_id).get("version")
        if not version:
            raise AppError(status_code=503, code="MODEL_UNAVAILABLE", message="No anomaly model is registered")
        return str(version)

    def activate(self, tenant_id: UUID, version: str, *, actor_id: str, reason: str) -> dict[str, Any]:
        self.load(version)  # must load and verify before it can become active
        previous = self.active_state(tenant_id).get("version")
        state = {
            "version": version,
            "activated_by": actor_id,
            "activated_at": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
            "previous_version": previous,
        }
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path(tenant_id).with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(self._state_path(tenant_id))
        return state


_REGISTRY: ModelRegistry | None = None


def get_model_registry() -> ModelRegistry:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = ModelRegistry()
    return _REGISTRY
