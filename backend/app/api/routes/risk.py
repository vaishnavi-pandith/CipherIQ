"""Risk posture and quantum readiness routes (Dev 1)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.risk_engine.roadmap import MigrationRoadmapService
from app.risk_engine.scorer import DefaultRiskService
from app.schemas.risk import MigrationRoadmapResponse, QuantumReadinessResponse, RiskPostureResponse

router = APIRouter(tags=["risk"])


@router.get("/risk/posture", response_model=RiskPostureResponse)
def get_risk_posture(
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> RiskPostureResponse:
    return DefaultRiskService(db).evaluate_posture(tenant_id=auth.tenant_id)


@router.get("/quantum/readiness", response_model=QuantumReadinessResponse)
def get_quantum_readiness(
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> QuantumReadinessResponse:
    return DefaultRiskService(db).compute_quantum_readiness(tenant_id=auth.tenant_id)


@router.get("/risk/roadmap", response_model=MigrationRoadmapResponse)
def get_migration_roadmap(
    include_ml: bool = Query(default=True, description="Use ML anomaly flags as an evidence-collection cue"),
    auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "approver", "auditor", "admin")),
    db: Session = Depends(get_db),
) -> MigrationRoadmapResponse:
    """RISK-03: dependency-aware phased roadmap derived from tenant evidence (proposes only)."""
    return MigrationRoadmapResponse(**MigrationRoadmapService(db).build(tenant_id=auth.tenant_id, include_ml=include_ml))
