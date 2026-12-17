"""Risk posture and quantum readiness routes (Dev 1)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.auth.rbac import AuthContext, require_roles
from app.schemas.risk import DimensionScore, QuantumReadinessResponse, RiskPostureResponse

router = APIRouter(tags=["risk"])


@router.get("/risk/posture", response_model=RiskPostureResponse)
def get_risk_posture(
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> RiskPostureResponse:
    now = datetime.now(timezone.utc)
    dimensions = [
        DimensionScore(
            dimension=name,
            score=None,
            status="unknown",
            coverage_ratio=0.0,
            unknown_fields=["no_observations_yet"],
        )
        for name in (
            "transport_security",
            "key_establishment",
            "authentication_signatures",
            "endpoint_message_pqc",
            "operational_hygiene",
        )
    ]
    return RiskPostureResponse(
        assessment_id=None,
        assessed_at=now,
        overall_status="unknown",
        coverage_ratio=0.0,
        dimensions=dimensions,
        critical_overrides=[],
    )


@router.get("/quantum/readiness", response_model=QuantumReadinessResponse)
def get_quantum_readiness(
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> QuantumReadinessResponse:
    return QuantumReadinessResponse(
        assessed_at=datetime.now(timezone.utc),
        hndl_exposure_status="unknown",
        confidentiality_horizon_years=None,
        dependencies=[],
        roadmap=[],
    )
