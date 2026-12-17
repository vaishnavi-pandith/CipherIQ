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


# ---- RISK-03 dependency-aware migration roadmap (Sprint 3, Dev 1) ----------------------------
class RoadmapPrerequisite(BaseModel):
    action_id: str
    status: str
    satisfied: bool


class MoscaScenario(BaseModel):
    threat_years_scenario: int
    exposed: bool
    margin_years: float


class RoadmapItem(BaseModel):
    action_id: str
    title: str
    phase: int
    rank: int = 0
    status: str = Field(description="ready | blocked | completed")
    priority_score: float
    asset_ids: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    closes_rules: list[str] = Field(default_factory=list)
    open_finding_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)
    prerequisites: list[RoadmapPrerequisite] = Field(default_factory=list)
    effort_estimate: str
    migration_years_assumption: float
    mosca_scenarios: list[MoscaScenario] = Field(default_factory=list)
    owner_role: str
    controls: list[str] = Field(default_factory=list)
    rollback: str
    assumptions: list[str] = Field(default_factory=list)


class RoadmapPhase(BaseModel):
    phase: int
    name: str
    goal: str
    items: list[RoadmapItem] = Field(default_factory=list)


class MigrationRoadmapResponse(BaseModel):
    roadmap_version: str
    generated_at: datetime
    hndl_exposure_status: str
    threat_scenarios_years: list[int]
    coverage: dict[str, int | bool]
    phases: list[RoadmapPhase]
    invariants: list[str]
