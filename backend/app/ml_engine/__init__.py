"""M04 behavioural anomaly engine (Isolation Forest, pure Python, JSON artifacts).

Scope boundary (docs/specs/ml.md): ML flags *behaviour that is unlike the benign lab
baseline*. It never decides standards compliance (that is the deterministic rule
engine) and never claims causal attack detection. A flag asks agents and analysts
for more evidence; it does not change risk scores or trigger actions.
"""

from app.ml_engine.features import FEATURE_SCHEMA_VERSION, FEATURES, extract_batch
from app.ml_engine.iforest import IsolationForest
from app.ml_engine.service import DefaultMLAnomalyService

__all__ = [
    "FEATURE_SCHEMA_VERSION",
    "FEATURES",
    "DefaultMLAnomalyService",
    "IsolationForest",
    "extract_batch",
]
