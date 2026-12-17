"""M04 anomaly engine API schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["anomalous", "borderline", "normal", "insufficient_evidence"]


class FeatureDeviation(BaseModel):
    feature: str
    label: str
    unit: str
    value: float
    baseline: float | None = None
    baseline_kind: Literal["median", "rate"]
    baseline_p05: float | None = None
    baseline_p95: float | None = None
    direction: Literal["higher", "lower", "present", "absent"]
    deviation: float = Field(description="Robust z (numeric) or rarity score (binary), capped at 10")
    ratio_to_baseline: float | None = None
    description: str


class UnobservedFeature(BaseModel):
    feature: str
    label: str
    baseline_presence_rate: float


class ViewScore(BaseModel):
    view: str
    label: str
    score: float
    novel_value: bool = False


class SessionAnomaly(BaseModel):
    session_id: str
    capture_id: str
    asset_id: str | None = None
    stream_id: str
    protocol: str
    observed_at: str
    model_version: str
    model_sha256: str
    feature_schema_version: str
    score: float | None = Field(
        default=None, description="Calibrated: share of the training baseline that is less unusual"
    )
    threshold: float
    borderline_band: float
    margin: float | None = None
    flagged: bool
    verdict: Verdict
    verdict_reason: str
    coverage: float
    missing_features: list[str] = Field(default_factory=list)
    driving_view: str | None = None
    driving_view_label: str | None = None
    view_scores: list[ViewScore] = Field(default_factory=list)
    top_deviations: list[FeatureDeviation] = Field(default_factory=list)
    unobserved_features: list[UnobservedFeature] = Field(default_factory=list)
    recommended_action: Literal["request_more_evidence", "collect_more_evidence", "none"]
    disclaimer: str


class AnomalyListResponse(BaseModel):
    model_version: str
    items: list[SessionAnomaly]
    total: int
    counts: dict[str, int] = Field(default_factory=dict)


class ModelVersionSummary(BaseModel):
    version: str
    sha256: str
    feature_set: str
    feature_count: int
    summary: str
    trained_on: str
    threshold: float
    active: bool = False


class ModelActivation(BaseModel):
    version: str
    activated_by: str | None = None
    activated_at: str | None = None
    reason: str
    previous_version: str | None = None


class ModelCard(BaseModel):
    version: str
    sha256: str
    feature_schema_version: str
    feature_set: str
    features: list[dict[str, Any]]
    views: list[dict[str, Any]]
    threshold: float
    borderline_band: float
    min_coverage: float
    training: dict[str, Any]
    metrics: dict[str, Any]
    activation: ModelActivation
    intended_use: str
    limitations: list[str]


class ModelListResponse(BaseModel):
    active_version: str
    models: list[ModelVersionSummary]


class ActivateModelRequest(BaseModel):
    reason: str = Field(min_length=8, max_length=300)


class DriftFeature(BaseModel):
    feature: str
    label: str
    psi: float | None = None
    status: Literal["stable", "watch", "drift", "no_data"]
    observed: int


class DriftResponse(BaseModel):
    model_version: str
    status: Literal["stable", "watch", "drift", "insufficient_data"]
    sessions_considered: int
    min_sessions: int
    flag_rate: float | None = None
    expected_benign_flag_rate: float
    features: list[DriftFeature] = Field(default_factory=list)
