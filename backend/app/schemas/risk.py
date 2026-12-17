"""Risk posture and quantum readiness schemas (Dev 1)."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class DimensionScore(BaseModel):
    dimension: str
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    status: str
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    unknown_fields: list[str] = Field(default_factory=list)


class RiskPostureResponse(BaseModel):
    assessment_id: UUID | None = None
    assessed_at: datetime
    overall_status: str
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    dimensions: list[DimensionScore] = Field(default_factory=list)
    critical_overrides: list[str] = Field(default_factory=list)


class MigrationPhase(BaseModel):
    phase: str
    title: str
    priority: str
    target_controls: list[str] = Field(default_factory=list)


class QuantumReadinessResponse(BaseModel):
    assessed_at: datetime
    hndl_exposure_status: str
    confidentiality_horizon_years: int | None = None
    dependencies: list[str] = Field(default_factory=list)
    roadmap: list[MigrationPhase] = Field(default_factory=list)
