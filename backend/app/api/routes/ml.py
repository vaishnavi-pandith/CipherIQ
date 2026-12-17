"""M04 anomaly engine routes: scoring, model card, lifecycle (rollback) and drift (Dev 1)."""

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.ml_engine.features import FEATURE_BY_NAME, FEATURE_VIEW
from app.ml_engine.registry import get_model_registry
from app.ml_engine.service import DefaultMLAnomalyService
from app.models import AuditLog
from app.schemas.ml import (
    ActivateModelRequest,
    AnomalyListResponse,
    DriftResponse,
    ModelActivation,
    ModelCard,
    ModelListResponse,
    ModelVersionSummary,
    SessionAnomaly,
)

router = APIRouter(tags=["ml"])

READERS = ("viewer", "analyst", "operator", "approver", "auditor", "admin")
INTENDED_USE = (
    "Flag mail sessions whose behaviour departs from the benign lab baseline so that agents and "
    "analysts collect more evidence. Not a compliance verdict, not an attack attribution, and it "
    "never changes the deterministic risk score or triggers an action."
)
LIMITATIONS = [
    "Trained and evaluated on a synthetic cyber-range; no claim of real-world detection rates.",
    "Unseen network conditions raise false positives (held-out congested WAN); watch the drift view.",
    "Passive TLS 1.3 hides certificates and payloads; those signals are absent, not assumed.",
    "Explanations are descriptive deviations from the baseline, not causal attributions.",
    "Retraining is offline and reviewed; the API can only switch between registered, hash-pinned versions.",
]
_VERSION = Path(pattern=r"^[A-Za-z0-9._-]{1,64}$")


@router.get("/ml/model", response_model=ModelCard)
def get_active_model_card(
    auth: AuthContext = Depends(require_roles(*READERS)),
) -> ModelCard:
    registry = get_model_registry()
    state = registry.active_state(auth.tenant_id)
    model = registry.load(registry.active_version(auth.tenant_id))
    art = model.artifact
    return ModelCard(
        version=model.version,
        sha256=model.sha256,
        feature_schema_version=art["feature_schema_version"],
        feature_set=art["feature_set"],
        features=[
            {
                "name": n,
                "label": FEATURE_BY_NAME[n].label,
                "view": FEATURE_VIEW[n],
                "unit": FEATURE_BY_NAME[n].unit,
                "description": FEATURE_BY_NAME[n].description,
                "baseline_median": art["baseline"][n]["median"],
            }
            for n in art["features"]
        ],
        views=[{"name": v.name, "label": v.label, "columns": len(v.column_index),
                "trees": len(v.forest.trees)} for v in model.views],
        threshold=model.threshold,
        borderline_band=model.band,
        min_coverage=model.min_coverage,
        training=art["training"],
        metrics=art.get("metrics", {}),
        activation=ModelActivation(**{**state, "version": model.version}),
        intended_use=INTENDED_USE,
        limitations=LIMITATIONS,
    )


@router.get("/ml/models", response_model=ModelListResponse)
def list_models(auth: AuthContext = Depends(require_roles(*READERS))) -> ModelListResponse:
    registry = get_model_registry()
    active = registry.active_version(auth.tenant_id)
    return ModelListResponse(
        active_version=active,
        models=[
            ModelVersionSummary(**{k: m[k] for k in ModelVersionSummary.model_fields if k in m},
                                active=m["version"] == active)
            for m in registry.manifest().get("models", [])
        ],
    )


@router.post("/ml/models/{version}/activate", response_model=ModelActivation)
def activate_model(
    body: ActivateModelRequest,
    version: str = _VERSION,
    auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ModelActivation:
    """Roll the tenant forward/back to a registered, hash-verified model version (audited)."""
    registry = get_model_registry()
    previous = registry.active_state(auth.tenant_id).get("version")
    outcome = "failure"
    try:
        state = registry.activate(auth.tenant_id, version, actor_id=auth.actor_id, reason=body.reason)
        outcome = "success"
        return ModelActivation(**state)
    finally:
        db.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                actor_id=auth.actor_id,
                action="ml.model_activated",
                resource=f"ml_model:{version}",
                outcome=outcome,
                correlation_id=auth.request_id,
                details={"previous_version": previous, "reason": body.reason[:300]},
            )
        )
        db.commit()


@router.get("/sessions/{session_id}/anomaly", response_model=SessionAnomaly)
def get_session_anomaly(
    session_id: UUID,
    model_version: str | None = Query(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$"),
    auth: AuthContext = Depends(require_roles("analyst", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> SessionAnomaly:
    result = DefaultMLAnomalyService(db).score_session(
        tenant_id=auth.tenant_id, session_id=session_id, model_version=model_version
    )
    return SessionAnomaly(**result)


@router.get("/ml/anomalies", response_model=AnomalyListResponse)
def list_anomalies(
    capture_id: UUID | None = Query(default=None),
    verdict: str | None = Query(default=None, pattern=r"^(anomalous|borderline|normal|insufficient_evidence)$"),
    limit: int = Query(default=100, ge=1, le=500),
    auth: AuthContext = Depends(require_roles("analyst", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> AnomalyListResponse:
    """Sessions ranked most-unusual first, scored by the tenant's active model."""
    version, scored = DefaultMLAnomalyService(db).score_sessions(
        tenant_id=auth.tenant_id, capture_id=capture_id, limit=2000
    )
    counts = Counter(s["verdict"] for s in scored)
    if verdict is not None:
        scored = [s for s in scored if s["verdict"] == verdict]
    return AnomalyListResponse(
        model_version=version,
        items=[SessionAnomaly(**s) for s in scored[:limit]],
        total=len(scored),
        counts=dict(counts),
    )


@router.get("/ml/drift", response_model=DriftResponse)
def get_drift(
    auth: AuthContext = Depends(require_roles("analyst", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> DriftResponse:
    return DriftResponse(**DefaultMLAnomalyService(db).drift(tenant_id=auth.tenant_id))
