"""Model artifact, vectorisation, scoring, explanation and drift statistics.

The training pipeline and the API both score through :func:`score_row`, so evaluation
metrics describe exactly what the API serves (no train/serve skew).
"""

from __future__ import annotations

from dataclasses import dataclass
import bisect
import hashlib
import json
import math
from typing import Any, Sequence

from app.ml_engine.features import (
    FEATURE_BY_NAME,
    FEATURE_SCHEMA_VERSION,
    FeatureRow,
    transform,
)
from app.ml_engine.iforest import IsolationForest

ARTIFACT_FORMAT = "cipheriq-iforest/1"
DISCLAIMER = (
    "Behavioural deviation from a synthetic lab baseline. It is a reason to collect more "
    "evidence, not proof of an attack, and it does not change the deterministic risk score."
)
MAX_DEVIATIONS = 5
MIN_DEVIATION = 1.5


def canonical_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def input_columns(features: Sequence[str]) -> list[str]:
    cols = list(features)
    cols += [f"{n}__missing" for n in features if FEATURE_BY_NAME[n].can_be_missing]
    return cols


def fit_baseline(rows: Sequence[FeatureRow], features: Sequence[str]) -> dict[str, Any]:
    """Imputation, robust statistics and drift bins, fitted on TRAINING rows only."""
    baseline: dict[str, Any] = {}
    imputation: dict[str, float] = {}
    drift_bins: dict[str, Any] = {}
    total = len(rows)
    for name in features:
        spec = FEATURE_BY_NAME[name]
        raw = sorted(r.values[name] for r in rows if r.values.get(name) is not None)  # type: ignore[misc]
        tvals = sorted(transform(name, v) for v in raw)
        presence = len(raw) / total if total else 0.0
        t_median = _quantile(tvals, 0.5)
        t_mad = _quantile(sorted(abs(v - t_median) for v in tvals), 0.5) if tvals else 0.0
        t_p05, t_p95 = _quantile(tvals, 0.05), _quantile(tvals, 0.95)
        imputation[name] = round(t_median, 6)
        entry: dict[str, Any] = {
            "presence_rate": round(presence, 6),
            "median": round(_quantile(raw, 0.5), 6) if raw else None,
            "p05": round(_quantile(raw, 0.05), 6) if raw else None,
            "p95": round(_quantile(raw, 0.95), 6) if raw else None,
            "t_median": round(t_median, 6),
            "t_scale": round(max(1.4826 * t_mad, 0.25 * (t_p95 - t_p05), 0.05), 6),
        }
        if spec.kind == "binary":
            entry["rate"] = round(sum(raw) / len(raw), 6) if raw else 0.0
            drift_bins[name] = {"edges": [0.5], "expected": _proportions([1 if v >= 0.5 else 0 for v in raw], 2)}
        else:
            edges = sorted({round(_quantile(tvals, q / 10), 6) for q in range(1, 10)}) if tvals else []
            drift_bins[name] = {
                "edges": edges,
                "expected": _proportions([_bin_index(v, edges) for v in tvals], len(edges) + 1),
            }
        baseline[name] = entry
    return {"baseline": baseline, "imputation": imputation, "drift_bins": drift_bins}


def _bin_index(value: float, edges: Sequence[float]) -> int:
    for i, edge in enumerate(edges):
        if value < edge:
            return i
    return len(edges)


def _proportions(indices: Sequence[int], n_bins: int) -> list[float]:
    counts = [0] * n_bins
    for i in indices:
        counts[i] += 1
    total = sum(counts) or 1
    return [round(c / total, 6) for c in counts]


@dataclass
class ModelView:
    name: str
    label: str
    column_index: list[int]
    forest: IsolationForest
    calibration: list[float]
    constant_columns: dict[int, float]

    def calibrated(self, sub: Sequence[float]) -> tuple[float, bool]:
        """Training-baseline percentile of the raw score (+ novelty guard). Returns (score, novel)."""
        for pos, value in self.constant_columns.items():
            if abs(sub[pos] - value) > 1e-9:
                return 1.0, True
        raw = self.forest.score(sub)
        q = self.calibration
        n = len(q)
        if not n:
            return raw, False
        i = bisect.bisect_right(q, raw)
        if i < n:
            return i / (n + 1), False
        frac = min(1.0, (raw - q[-1]) / max(1e-9, 1.0 - q[-1]))
        return (n + frac) / (n + 1), False


@dataclass
class LoadedModel:
    version: str
    sha256: str
    artifact: dict[str, Any]
    views: list[ModelView]

    def view_scores(self, vector: Sequence[float]) -> list[tuple[ModelView, float, bool]]:
        out = []
        for v in self.views:
            score, novel = v.calibrated([vector[i] for i in v.column_index])
            out.append((v, score, novel))
        return out

    def score_vector(self, vector: Sequence[float]) -> float:
        """Max over calibrated views: a session is as unusual as its most unusual facet."""
        return max(score for _v, score, _n in self.view_scores(vector))

    @property
    def features(self) -> list[str]:
        return list(self.artifact["features"])

    @property
    def threshold(self) -> float:
        return float(self.artifact["threshold"])

    @property
    def band(self) -> float:
        return float(self.artifact.get("borderline_band", 0.02))

    @property
    def min_coverage(self) -> float:
        return float(self.artifact.get("min_coverage", 0.5))


def parse_artifact(raw: bytes, *, expected_sha256: str | None, version: str) -> LoadedModel:
    """Load a JSON artifact; refuse on hash mismatch, wrong format or schema drift."""
    digest = sha256_hex(raw)
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError(f"model {version} failed integrity check")
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError("model artifact too large")
    artifact = json.loads(raw.decode("utf-8"))
    if artifact.get("artifact_format") != ARTIFACT_FORMAT:
        raise ValueError("unsupported artifact format")
    if artifact.get("model_version") != version:
        raise ValueError("artifact version does not match registry entry")
    if artifact.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise ValueError(
            f"model expects feature schema {artifact.get('feature_schema_version')}, "
            f"server extracts {FEATURE_SCHEMA_VERSION}"
        )
    unknown = [f for f in artifact.get("features", []) if f not in FEATURE_BY_NAME]
    if unknown:
        raise ValueError(f"artifact references unknown features: {unknown}")
    columns = input_columns(artifact["features"])
    raw_views = artifact.get("views")
    if not isinstance(raw_views, list) or not raw_views or len(raw_views) > 16:
        raise ValueError("artifact must define 1-16 views")
    views: list[ModelView] = []
    for raw_view in raw_views:
        cols = list(raw_view["columns"])
        if not cols or any(c not in columns for c in cols):
            raise ValueError(f"view {raw_view.get('name')} references unknown columns")
        forest = IsolationForest.from_dict(raw_view["forest"])
        if forest.n_features != len(cols):
            raise ValueError("forest width does not match view columns")
        calibration = [float(x) for x in raw_view.get("calibration", [])]
        if calibration != sorted(calibration) or any(not (0.0 <= x <= 1.0) for x in calibration):
            raise ValueError("calibration must be sorted scores in [0, 1]")
        constants = {cols.index(c): float(v) for c, v in dict(raw_view.get("constant_columns", {})).items()
                     if c in cols}
        views.append(ModelView(str(raw_view["name"]), str(raw_view.get("label", raw_view["name"])),
                               [columns.index(c) for c in cols], forest, calibration, constants))
    return LoadedModel(version=version, sha256=digest, artifact=artifact, views=views)


def vectorize(row: FeatureRow, features: Sequence[str], imputation: dict[str, float]) -> list[float]:
    values: list[float] = []
    flags: list[float] = []
    for name in features:
        v = row.values.get(name)
        values.append(imputation[name] if v is None else transform(name, float(v)))
        if FEATURE_BY_NAME[name].can_be_missing:
            flags.append(1.0 if v is None else 0.0)
    return values + flags


def coverage(row: FeatureRow, features: Sequence[str]) -> float:
    if not features:
        return 0.0
    return sum(1 for n in features if row.values.get(n) is not None) / len(features)


def explain(row: FeatureRow, model: LoadedModel) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Descriptive deviations from the training baseline (not causal attributions)."""
    baseline = model.artifact["baseline"]
    deviations: list[dict[str, Any]] = []
    unobserved: list[dict[str, Any]] = []
    for name in model.features:
        spec = FEATURE_BY_NAME[name]
        b = baseline[name]
        v = row.values.get(name)
        if v is None:
            if b["presence_rate"] >= 0.9:
                unobserved.append(
                    {
                        "feature": name,
                        "label": spec.label,
                        "baseline_presence_rate": b["presence_rate"],
                    }
                )
            continue
        if spec.kind == "binary":
            rate = float(b.get("rate", 0.0))
            n_eff = 1000.0
            if v >= 0.5 and rate < 0.5:
                score = min(10.0, -math.log10(max(rate, 1.0 / n_eff)) * 2.0)
                direction = "present"
            elif v < 0.5 and rate > 0.5:
                score = min(10.0, -math.log10(max(1.0 - rate, 1.0 / n_eff)) * 2.0)
                direction = "absent"
            else:
                continue
            item = {
                "feature": name,
                "label": spec.label,
                "unit": spec.unit,
                "value": v,
                "baseline": rate,
                "baseline_kind": "rate",
                "direction": direction,
                "deviation": round(score, 2),
                "description": spec.description,
            }
        else:
            z = (transform(name, v) - b["t_median"]) / b["t_scale"]
            item = {
                "feature": name,
                "label": spec.label,
                "unit": spec.unit,
                "value": round(v, 4),
                "baseline": b["median"],
                "baseline_kind": "median",
                "baseline_p05": b["p05"],
                "baseline_p95": b["p95"],
                "direction": "higher" if z > 0 else "lower",
                "deviation": round(min(abs(z), 10.0), 2),
                "description": spec.description,
            }
            if spec.transform == "log1p" and b["median"] not in (None, 0):
                item["ratio_to_baseline"] = round((v + 1.0) / (float(b["median"]) + 1.0), 2)
        if item["deviation"] >= MIN_DEVIATION:
            deviations.append(item)
    deviations.sort(key=lambda d: (-d["deviation"], d["feature"]))
    return deviations[:MAX_DEVIATIONS], unobserved


def score_row(row: FeatureRow, model: LoadedModel) -> dict[str, Any]:
    """Score one session row; fail closed to ``insufficient_evidence`` when blind."""
    cov = coverage(row, model.features)
    base: dict[str, Any] = {
        "model_version": model.version,
        "model_sha256": model.sha256,
        "feature_schema_version": model.artifact["feature_schema_version"],
        "threshold": model.threshold,
        "borderline_band": model.band,
        "coverage": round(cov, 4),
        "missing_features": [n for n in model.features if row.values.get(n) is None],
        "disclaimer": DISCLAIMER,
    }
    if not row.flow_stats_present or cov < model.min_coverage:
        return {
            **base,
            "score": None,
            "flagged": False,
            "verdict": "insufficient_evidence",
            "verdict_reason": (
                "Session was parsed without flow statistics (re-ingest the capture)"
                if not row.flow_stats_present
                else f"Only {cov:.0%} of model features observable (< {model.min_coverage:.0%})"
            ),
            "driving_view": None,
            "driving_view_label": None,
            "view_scores": [],
            "top_deviations": [],
            "unobserved_features": [],
            "recommended_action": "collect_more_evidence",
        }
    vec = vectorize(row, model.features, model.artifact["imputation"])
    per_view = model.view_scores(vec)
    score = max(sc for _v, sc, _n in per_view)
    driving = max(per_view, key=lambda item: item[1])[0]
    thr, band = model.threshold, model.band
    if score >= thr + band:
        verdict = "anomalous"
    elif score >= thr - band:
        verdict = "borderline"
    else:
        verdict = "normal"
    deviations, unobserved = explain(row, model)
    margin = score - thr
    return {
        **base,
        "score": round(score, 4),
        "flagged": score >= thr,
        "verdict": verdict,
        "margin": round(margin, 4),
        "verdict_reason": (
            f"{driving.label}: more unusual than {score:.1%} of the training baseline "
            f"(threshold {thr:.1%}, chosen on validation)"
        ),
        "driving_view": driving.name,
        "driving_view_label": driving.label,
        "view_scores": [
            {"view": v.name, "label": v.label, "score": round(sc, 4), "novel_value": novel}
            for v, sc, novel in per_view
        ],
        "top_deviations": deviations,
        "unobserved_features": unobserved,
        "recommended_action": (
            "request_more_evidence" if verdict in {"anomalous", "borderline"} else "none"
        ),
    }


def psi(expected: Sequence[float], actual: Sequence[float]) -> float:
    eps = 1e-4
    total = 0.0
    for e, a in zip(expected, actual):
        e2, a2 = max(e, eps), max(a, eps)
        total += (a2 - e2) * math.log(a2 / e2)
    return total


def drift_report(rows: Sequence[FeatureRow], model: LoadedModel) -> list[dict[str, Any]]:
    """Population Stability Index per feature vs the training distribution."""
    out: list[dict[str, Any]] = []
    for name in model.features:
        bins = model.artifact["drift_bins"][name]
        edges = bins["edges"]
        vals = [row.values[name] for row in rows if row.values.get(name) is not None]
        if FEATURE_BY_NAME[name].kind == "binary":
            idx = [1 if float(v) >= 0.5 else 0 for v in vals]  # type: ignore[arg-type]
        else:
            idx = [_bin_index(transform(name, float(v)), edges) for v in vals]  # type: ignore[arg-type]
        if not idx:
            out.append({"feature": name, "label": FEATURE_BY_NAME[name].label, "psi": None,
                        "status": "no_data", "observed": 0})
            continue
        actual = _proportions(idx, len(bins["expected"]))
        value = psi(bins["expected"], actual)
        status = "stable" if value < 0.1 else ("watch" if value < 0.25 else "drift")
        out.append({"feature": name, "label": FEATURE_BY_NAME[name].label, "psi": round(value, 4),
                    "status": status, "observed": len(idx)})
    return out
