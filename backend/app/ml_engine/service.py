"""Tenant-scoped MLAnomalyService implementation used by the API and the agent gateway."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.interfaces import MLAnomalyService
from app.ml_engine.features import FeatureRow, SessionRecord, extract_batch
from app.ml_engine.model import drift_report, score_row
from app.ml_engine.registry import ModelRegistry, get_model_registry
from app.models import NetworkSession

MAX_CONTEXT_SESSIONS = 2000
DRIFT_MIN_SESSIONS = 30


def _record(row: NetworkSession) -> SessionRecord:
    return SessionRecord(
        group_key=str(row.capture_id),
        server_key=f"{row.dst_ip}:{row.dst_port}",
        observed_at=row.observed_at,
        protocol=row.protocol,
        tls_fields=dict(row.tls_fields or {}),
        ref=str(row.id),
        client_key=row.src_ip,
    )


class DefaultMLAnomalyService(MLAnomalyService):
    def __init__(self, db: Session, registry: ModelRegistry | None = None) -> None:
        self.db = db
        self.registry = registry or get_model_registry()

    def _capture_rows(self, tenant_id: UUID, capture_id: UUID) -> list[NetworkSession]:
        return (
            self.db.query(NetworkSession)
            .filter(NetworkSession.tenant_id == tenant_id, NetworkSession.capture_id == capture_id)
            .order_by(NetworkSession.observed_at.asc(), NetworkSession.id.asc())
            .limit(MAX_CONTEXT_SESSIONS)
            .all()
        )

    def _features_for_capture(self, tenant_id: UUID, capture_id: UUID) -> tuple[list[NetworkSession], list[FeatureRow]]:
        rows = self._capture_rows(tenant_id, capture_id)
        return rows, extract_batch(_record(r) for r in rows)

    def _decorate(self, row: NetworkSession, scored: dict[str, Any]) -> dict[str, Any]:
        return {
            "session_id": str(row.id),
            "capture_id": str(row.capture_id),
            "asset_id": str(row.asset_id) if row.asset_id else None,
            "stream_id": row.stream_id,
            "protocol": row.protocol,
            "observed_at": row.observed_at.isoformat(),
            **scored,
        }

    def score_session(
        self, *, tenant_id: UUID, session_id: UUID, model_version: str | None = None
    ) -> dict[str, Any]:
        target = self.db.query(NetworkSession).filter_by(id=session_id, tenant_id=tenant_id).first()
        if target is None:
            raise AppError(status_code=404, code="SESSION_NOT_FOUND", message=f"Session {session_id} not found")
        model = self.registry.load(model_version or self.registry.active_version(tenant_id))
        rows, feats = self._features_for_capture(tenant_id, target.capture_id)
        for row, feat in zip(rows, feats):
            if row.id == target.id:
                return self._decorate(row, score_row(feat, model))
        # Session beyond the context cap: score it alone (context features from itself only).
        feat = extract_batch([_record(target)])[0]
        return self._decorate(target, score_row(feat, model))

    def score_sessions(
        self,
        *,
        tenant_id: UUID,
        capture_id: UUID | None = None,
        asset_ids: list[UUID] | None = None,
        limit: int = 500,
    ) -> tuple[str, list[dict[str, Any]]]:
        model = self.registry.load(self.registry.active_version(tenant_id))
        query = self.db.query(NetworkSession.capture_id).filter(NetworkSession.tenant_id == tenant_id)
        if capture_id is not None:
            query = query.filter(NetworkSession.capture_id == capture_id)
        if asset_ids:
            query = query.filter(NetworkSession.asset_id.in_(asset_ids))
        capture_ids = [c for (c,) in query.distinct().limit(50).all()]
        results: list[dict[str, Any]] = []
        wanted = set(asset_ids or [])
        for cid in capture_ids:
            rows, feats = self._features_for_capture(tenant_id, cid)
            for row, feat in zip(rows, feats):
                if wanted and row.asset_id not in wanted:
                    continue
                results.append(self._decorate(row, score_row(feat, model)))
        results.sort(key=lambda r: (-(r["score"] if r["score"] is not None else -1.0), r["session_id"]))
        return model.version, results[:limit]

    def drift(self, *, tenant_id: UUID, limit: int = 500) -> dict[str, Any]:
        model = self.registry.load(self.registry.active_version(tenant_id))
        recent = (
            self.db.query(NetworkSession)
            .filter(NetworkSession.tenant_id == tenant_id)
            .order_by(NetworkSession.observed_at.desc())
            .limit(limit)
            .all()
        )
        feats = [f for f in extract_batch(_record(r) for r in recent) if f.flow_stats_present]
        expected_rate = float(model.artifact.get("metrics", {}).get("validation", {}).get("benign_flag_rate", 0.0))
        if len(feats) < DRIFT_MIN_SESSIONS:
            return {
                "model_version": model.version,
                "status": "insufficient_data",
                "sessions_considered": len(feats),
                "min_sessions": DRIFT_MIN_SESSIONS,
                "features": [],
                "flag_rate": None,
                "expected_benign_flag_rate": expected_rate,
            }
        scored = [score_row(f, model) for f in feats]
        flag_rate = sum(1 for s in scored if s["flagged"]) / len(scored)
        per_feature = drift_report(feats, model)
        worst = max((f["psi"] for f in per_feature if f["psi"] is not None), default=0.0)
        status = "stable" if worst < 0.1 else ("watch" if worst < 0.25 else "drift")
        return {
            "model_version": model.version,
            "status": status,
            "sessions_considered": len(feats),
            "min_sessions": DRIFT_MIN_SESSIONS,
            "features": sorted(per_feature, key=lambda f: -(f["psi"] or 0.0)),
            "flag_rate": round(flag_rate, 4),
            "expected_benign_flag_rate": expected_rate,
        }
