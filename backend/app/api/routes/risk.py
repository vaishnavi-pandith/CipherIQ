"""Risk posture and quantum readiness routes (Dev 1)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.risk_engine.scorer import DefaultRiskService
from app.schemas.risk import QuantumReadinessResponse, RiskPostureResponse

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
