"""Train, validate and evaluate the M04 Isolation Forest models; write versioned artifacts.

Usage (from ``backend/``)::

    python -m ml_training.train            # regenerate range, train v1 + v2, write outputs

Protocol (docs/specs/ml.md, docs/testing/evaluation.md):

1. Generate the synthetic range (``synthetic_range.default_run_plan``) and parse every
   capture with the production parser.
2. Group split by run/capture: train = benign-only runs; validation = seen families;
   test = held-out runs incl. two *unseen* families and one *unseen* topology.
3. Fit imputation / robust statistics / drift bins / forest on TRAIN only.
4. Pick the threshold on VALIDATION only (max F1 with benign FPR <= 3%).
5. Report TEST metrics once, beside deterministic-rule baselines, with run-level
   bootstrap 95% confidence intervals.

Outputs: model artifacts + registry, ``tests/benchmarks/results/ml_metrics.json``,
``tests/benchmarks/results/ml_dataset_manifest.json`` and ``docs/ml/model-card.md``.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import platform
import random
import statistics
import sys
import time
from typing import Any, Sequence

BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.forensics.pcap_parser import parse_pcap_bytes  # noqa: E402
from app.ml_engine.features import (  # noqa: E402
    ALL_FEATURES,
    FEATURE_SCHEMA_VERSION,
    FEATURE_VIEW,
    VIEWS,
    SESSION_FEATURES,
    FeatureRow,
    SessionRecord,
    extract_batch,
)
from app.ml_engine.iforest import IsolationForest  # noqa: E402
from app.ml_engine.model import (  # noqa: E402
    ARTIFACT_FORMAT,
    LoadedModel,
    canonical_bytes,
    fit_baseline,
    input_columns,
    parse_artifact,
    score_row,
    sha256_hex,
    vectorize,
)
from app.ml_engine.registry import MODELS_DIR, REGISTRY_FORMAT  # noqa: E402
from app.tls_audit.rules import evaluate_session_rules  # noqa: E402
from ml_training.synthetic_range import (  # noqa: E402
    FAMILIES,
    FAMILY_DESCRIPTIONS,
    GENERATOR_VERSION,
    TOPOLOGIES,
    build_run,
    default_run_plan,
)

REPO = BACKEND.parent
RESULTS_DIR = REPO / "tests" / "benchmarks" / "results"
MODEL_CARD = REPO / "docs" / "ml" / "model-card.md"
MAX_VALIDATION_FPR = 0.02
BORDERLINE_BAND = 0.02
MIN_COVERAGE = 0.5
N_TREES = 100
SAMPLE_SIZE = 256
BOOTSTRAP = 1000

def _views(features: tuple[str, ...]) -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (name, label, tuple(f for f in features if FEATURE_VIEW[f] == name))
        for name, label in VIEWS.items()
        if any(FEATURE_VIEW[f] == name for f in features)
    ]


MODEL_CONFIGS = (
    {
        "version": "iforest-v1",
        "feature_set": "session",
        "features": SESSION_FEATURES,
        "views": [("session", "All per-session features", SESSION_FEATURES)],
        "summary": "Single Isolation Forest over per-session behaviour (timing, volume, handshake outcome, "
                   "crypto class). Kept as the rollback target.",
    },
    {
        "version": "iforest-v2",
        "feature_set": "session+context",
        "features": ALL_FEATURES,
        "views": _views(ALL_FEATURES),
        "summary": "One calibrated forest per view (timing, volume, protocol, context), max-combined with a "
                   "novelty guard; adds client-server pair rate and failure ratio, server TLS share and PQC "
                   "regression.",
    },
)


@dataclass
class Example:
    run_id: str
    split: str
    topology: str
    label: str
    row: FeatureRow
    rules_high: bool
    rules_any: bool
    rule_ids: list[str]

    @property
    def y(self) -> int:
        return 0 if self.label == "benign" else 1


# ---------------------------------------------------------------- dataset ------------------
def build_dataset(seed: int, holdout_seed: int) -> tuple[list[Example], dict[str, Any]]:
    """Dev splits from ``seed``; a fresh 'holdout' copy of the test plan from ``holdout_seed``.

    The dev 'test' split was looked at while iterating on the design (see the model card's
    development log), so it is reported as dev-test. 'holdout' is generated from a seed
    that was never used during development and is evaluated once.
    """
    examples: list[Example] = []
    runs_manifest: list[dict[str, Any]] = []
    plan = list(default_run_plan(seed))
    for spec in default_run_plan(holdout_seed):
        if spec.split == "test":
            spec.split = "holdout"
            spec.run_id = spec.run_id.replace("-test-", "-holdout-").replace("run-", "hold-")
            plan.append(spec)
    for index, spec in enumerate(plan):
        gen = build_run(spec, index)
        parsed = parse_pcap_bytes(gen.pcap)
        records = []
        labels = []
        for sess in parsed:
            label = gen.labels.get(sess.stream_id)
            if label is None:
                raise RuntimeError(f"unlabelled stream {sess.stream_id} in {spec.run_id}")
            labels.append((sess, label))
            records.append(SessionRecord(
                group_key=spec.run_id,
                server_key=f"{sess.dst_ip}:{sess.dst_port}",
                observed_at=sess.observed_at,
                protocol=sess.protocol,
                tls_fields=sess.tls_fields,
                ref=f"{spec.run_id}/{sess.stream_id}",
                client_key=sess.src_ip,
            ))
        rows = extract_batch(records)
        for (sess, label), row in zip(labels, rows):
            findings = evaluate_session_rules(
                stream_id=sess.stream_id, protocol=sess.protocol, visibility=sess.visibility,
                tls_fields=sess.tls_fields, evidence_refs=[],
            )
            open_f = [f for f in findings if f.status == "open"]
            examples.append(Example(
                run_id=spec.run_id, split=spec.split, topology=spec.topology, label=label, row=row,
                rules_high=any(f.severity in {"critical", "high"} for f in open_f),
                rules_any=any(f.severity in {"critical", "high", "medium"} for f in open_f),
                rule_ids=sorted({f.rule_id for f in open_f}),
            ))
        counts = Counter(label for _s, label in labels)
        runs_manifest.append({
            "run_id": spec.run_id,
            "split": spec.split,
            "topology": spec.topology,
            "seed": spec.seed,
            "families": list(spec.families),
            "sessions": len(parsed),
            "label_counts": dict(sorted(counts.items())),
            "pcap_sha256": hashlib.sha256(gen.pcap).hexdigest(),
            "pcap_bytes": len(gen.pcap),
        })
    manifest = {
        "format": "cipheriq-ml-dataset/1",
        "generator_version": GENERATOR_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "base_seed": seed,
        "holdout_seed": holdout_seed,
        "split_strategy": "group split by run (capture); train benign-only; test holds out families "
                          "hndl_bulk_harvest + pqc_downgrade and topology wan-congested",
        "topologies": {k: v.description for k, v in TOPOLOGIES.items()},
        "families": FAMILY_DESCRIPTIONS,
        "excluded_from_features": ["ip addresses", "ports", "hostnames / SNI", "certificate names",
                                   "payload bytes", "run / scenario labels", "timestamps"],
        "runs": runs_manifest,
    }
    return examples, manifest


def leakage_checks(examples: Sequence[Example]) -> dict[str, Any]:
    by_split: dict[str, set[str]] = defaultdict(set)
    for ex in examples:
        by_split[ex.split].add(ex.run_id)
    overlap = {
        f"{a}&{b}": sorted(by_split[a] & by_split[b])
        for a, b in (("train", "validation"), ("train", "test"), ("validation", "test"),
                     ("train", "holdout"), ("validation", "holdout"), ("test", "holdout"))
    }
    train_labels = Counter(ex.label for ex in examples if ex.split == "train")

    def key(ex: Example) -> tuple:
        return tuple(round(ex.row.values[n], 6) if ex.row.values[n] is not None else None for n in ALL_FEATURES)

    train_keys = {key(ex) for ex in examples if ex.split == "train"}
    dup_test = sum(1 for ex in examples if ex.split == "test" and key(ex) in train_keys)
    identifiers = [n for n in ALL_FEATURES if any(t in n for t in ("ip", "port", "host", "sni", "label", "run"))]
    result = {
        "run_overlap_between_splits": overlap,
        "train_contains_only_benign": set(train_labels) == {"benign"},
        "test_rows_identical_to_a_train_row": dup_test,
        "identifier_like_feature_names": identifiers,
    }
    if any(overlap.values()) or not result["train_contains_only_benign"] or identifiers:
        raise RuntimeError(f"leakage check failed: {result}")
    return result


# ---------------------------------------------------------------- metrics ------------------
def confusion(y: Sequence[int], flag: Sequence[bool]) -> dict[str, float]:
    tp = sum(1 for a, b in zip(y, flag) if a == 1 and b)
    fp = sum(1 for a, b in zip(y, flag) if a == 0 and b)
    fn = sum(1 for a, b in zip(y, flag) if a == 1 and not b)
    tn = sum(1 for a, b in zip(y, flag) if a == 0 and not b)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4), "fpr": round(fpr, 4)}


def average_precision(y: Sequence[int], scores: Sequence[float]) -> float:
    order = sorted(range(len(y)), key=lambda i: -scores[i])
    positives = sum(y)
    if not positives:
        return 0.0
    tp = 0
    ap = 0.0
    for rank, i in enumerate(order, start=1):
        if y[i] == 1:
            tp += 1
            ap += tp / rank
    return round(ap / positives, 4)


def roc_auc(y: Sequence[int], scores: Sequence[float]) -> float:
    pos = [s for s, t in zip(scores, y) if t == 1]
    neg = [s for s, t in zip(scores, y) if t == 0]
    if not pos or not neg:
        return 0.0
    wins = 0.0
    neg_sorted = sorted(neg)
    import bisect
    for p in pos:
        lo = bisect.bisect_left(neg_sorted, p)
        hi = bisect.bisect_right(neg_sorted, p)
        wins += lo + 0.5 * (hi - lo)
    return round(wins / (len(pos) * len(neg)), 4)


def bootstrap_ci(examples: Sequence[Example], flags: Sequence[bool], seed: int) -> dict[str, list[float]]:
    """Run-level (cluster) bootstrap: resample whole captures, never single sessions."""
    runs = sorted({ex.run_id for ex in examples})
    idx_by_run: dict[str, list[int]] = defaultdict(list)
    for i, ex in enumerate(examples):
        idx_by_run[ex.run_id].append(i)
    rng = random.Random(seed)
    stats: dict[str, list[float]] = {"precision": [], "recall": [], "f1": [], "fpr": []}
    for _ in range(BOOTSTRAP):
        idx = [i for r in (rng.choice(runs) for _ in runs) for i in idx_by_run[r]]
        c = confusion([examples[i].y for i in idx], [flags[i] for i in idx])
        for k in stats:
            stats[k].append(c[k])

    def ci(vals: list[float]) -> list[float]:
        vals = sorted(vals)
        return [round(vals[int(0.025 * len(vals))], 4), round(vals[int(0.975 * len(vals)) - 1], 4)]

    return {k: ci(v) for k, v in stats.items()}


def per_family_recall(examples: Sequence[Example], flags: Sequence[bool]) -> dict[str, Any]:
    out = {}
    for fam in FAMILIES:
        idx = [i for i, ex in enumerate(examples) if ex.label == fam]
        if idx:
            hit = sum(1 for i in idx if flags[i])
            out[fam] = {"n": len(idx), "detected": hit, "recall": round(hit / len(idx), 4)}
    return out


def per_topology_fpr(examples: Sequence[Example], flags: Sequence[bool]) -> dict[str, Any]:
    out = {}
    for topo in TOPOLOGIES:
        idx = [i for i, ex in enumerate(examples) if ex.topology == topo and ex.y == 0]
        if idx:
            fp = sum(1 for i in idx if flags[i])
            out[topo] = {"benign": len(idx), "false_positives": fp, "fpr": round(fp / len(idx), 4)}
    return out


def detector_report(examples: Sequence[Example], flags: Sequence[bool], scores: Sequence[float] | None,
                    seed: int) -> dict[str, Any]:
    y = [ex.y for ex in examples]
    rep: dict[str, Any] = {
        **confusion(y, flags),
        "ci95_run_bootstrap": bootstrap_ci(examples, flags, seed),
        "per_family_recall": per_family_recall(examples, flags),
        "benign_fpr_by_topology": per_topology_fpr(examples, flags),
    }
    if scores is not None:
        rep["pr_auc"] = average_precision(y, scores)
        rep["roc_auc"] = roc_auc(y, scores)
    return rep


# ---------------------------------------------------------------- training -----------------
def choose_threshold(y: Sequence[int], scores: Sequence[float]) -> tuple[float, dict[str, Any]]:
    """Neyman-Pearson: the lowest threshold whose VALIDATION benign FPR stays within budget.

    Max-F1 was tried first and rejected on validation: large probe bursts dominate F1 and
    pushed the threshold above every small family. A fixed alert budget is also how a SOC
    actually tunes a detector.
    """
    benign = sorted(s for s, t in zip(scores, y) if t == 0)
    allowed_fp = int(MAX_VALIDATION_FPR * len(benign))
    # Flag strictly above the (allowed_fp+1)-th highest benign score.
    cut = benign[-(allowed_fp + 1)] if benign else 0.5
    t = round(cut + 1e-4, 4)
    c = confusion(y, [s >= t for s in scores])
    return t, {**c, "benign_flag_rate": c["fpr"],
               "rule": f"Neyman-Pearson: lowest threshold with validation benign FPR <= {MAX_VALIDATION_FPR}"}


def train_model(cfg: dict[str, Any], examples: Sequence[Example], seed: int, trained_on: str,
                manifest_sha: str) -> tuple[dict[str, Any], LoadedModel]:
    features = list(cfg["features"])
    train = [ex for ex in examples if ex.split == "train"]
    val = [ex for ex in examples if ex.split == "validation"]
    fitted = fit_baseline([ex.row for ex in train], features)
    X = [vectorize(ex.row, features, fitted["imputation"]) for ex in train]
    columns = input_columns(features)
    views = []
    for v_index, (view_name, view_label, view_features) in enumerate(cfg["views"]):
        cols = [c for c in columns if c.split("__")[0] in view_features]
        idx = [columns.index(c) for c in cols]
        sub = [[x[i] for i in idx] for x in X]
        forest = IsolationForest.fit(sub, n_trees=N_TREES, sample_size=SAMPLE_SIZE, seed=seed + v_index)
        rebuilt = IsolationForest.from_dict(forest.to_dict())
        constant = {c: sub[0][k] for k, c in enumerate(cols) if all(r[k] == sub[0][k] for r in sub)}
        views.append({
            "name": view_name, "label": view_label, "columns": cols, "forest": forest.to_dict(),
            # In-sample training scores: the view's own benign percentile scale.
            "calibration": sorted(round(rebuilt.score(r), 5) for r in sub),
            # Zero-variance columns: an Isolation Forest can never split on them.
            "constant_columns": constant,
        })

    artifact: dict[str, Any] = {
        "artifact_format": ARTIFACT_FORMAT,
        "model_version": cfg["version"],
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_set": cfg["feature_set"],
        "features": features,
        "input_columns": columns,
        "imputation": fitted["imputation"],
        "baseline": fitted["baseline"],
        "drift_bins": fitted["drift_bins"],
        "threshold": 0.5,
        "borderline_band": BORDERLINE_BAND,
        "min_coverage": MIN_COVERAGE,
        "training": {
            "trained_on": trained_on,
            "algorithm": "Isolation Forest (Liu et al. 2008) per feature view, max-combined "
                         "(feature bagging, Lazarevic & Kumar 2005); pure-Python implementation",
            "n_trees": N_TREES,
            "sample_size": SAMPLE_SIZE,
            "seed": seed,
            "train_rows": len(train),
            "train_runs": sorted({ex.run_id for ex in train}),
            "dataset_manifest_sha256": manifest_sha,
        },
        "views": views,
        "metrics": {},
    }
    # Score through the serialised artifact so validation sees the exact served model.
    staged = parse_artifact(canonical_bytes(artifact), expected_sha256=None, version=cfg["version"])
    val_scores = [staged.score_vector(vectorize(ex.row, features, fitted["imputation"])) for ex in val]
    threshold, val_metrics = choose_threshold([ex.y for ex in val], val_scores)
    val_metrics["pr_auc"] = average_precision([ex.y for ex in val], val_scores)
    artifact["threshold"] = threshold
    artifact["metrics"]["validation"] = val_metrics
    model = parse_artifact(canonical_bytes(artifact), expected_sha256=None, version=cfg["version"])
    return artifact, model


def evaluate(model: LoadedModel, examples: Sequence[Example], seed: int, split: str) -> dict[str, Any]:
    test = [ex for ex in examples if ex.split == split]
    t0 = time.perf_counter()
    latencies = []
    scored = []
    for ex in test:
        s0 = time.perf_counter()
        scored.append(score_row(ex.row, model))
        latencies.append((time.perf_counter() - s0) * 1e6)
    _ = time.perf_counter() - t0
    scores = [s["score"] if s["score"] is not None else 0.0 for s in scored]
    flags = [bool(s["flagged"]) for s in scored]
    latencies.sort()
    verdicts = Counter(s["verdict"] for s in scored)
    seen = {"mitm_tls_relay", "starttls_strip", "downgrade_probe_burst"}
    fam = per_family_recall(test, flags)

    def pooled(names: set[str]) -> float:
        n = sum(v["n"] for k, v in fam.items() if k in names)
        d = sum(v["detected"] for k, v in fam.items() if k in names)
        return round(d / n, 4) if n else 0.0

    return {
        **detector_report(test, flags, scores, seed),
        "threshold": model.threshold,
        "verdicts": dict(verdicts),
        "seen_family_recall": pooled(seen),
        "unseen_family_recall": pooled(set(FAMILIES) - seen),
        "fpr_seen_topologies": confusion(
            [ex.y for ex in test if ex.topology != "wan-congested"],
            [f for f, ex in zip(flags, test) if ex.topology != "wan-congested"],
        )["fpr"],
        "union_with_rules_high": confusion([ex.y for ex in test],
                                           [f or ex.rules_high for f, ex in zip(flags, test)]),
        "scoring_latency_us": {"p50": round(statistics.median(latencies), 1),
                               "p95": round(latencies[int(0.95 * len(latencies)) - 1], 1)},
    }


# ---------------------------------------------------------------- outputs ------------------
def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def model_card(metrics: dict[str, Any], manifest: dict[str, Any]) -> str:
    split_counts: dict[str, Counter] = defaultdict(Counter)
    for run in manifest["runs"]:
        for label, n in run["label_counts"].items():
            split_counts[run["split"]]["benign" if label == "benign" else "anomalous"] += n
    m1, m2 = metrics["models"]["iforest-v1"]["holdout"], metrics["models"]["iforest-v2"]["holdout"]
    d2 = metrics["models"]["iforest-v2"]["dev_test"]
    rh, ra = metrics["baselines"]["rules_high"], metrics["baselines"]["rules_any"]
    lines = [
        "# M04 anomaly model card",
        "",
        f"_Generated by `backend/ml_training/train.py` on {metrics['trained_on']} — do not edit by hand._",
        "",
        "## What it is for",
        "",
        "Flags mail sessions whose **behaviour** is unlike the benign lab baseline, so the Risk "
        "Intelligence agent and analysts collect more evidence. It does **not** decide compliance "
        "(the deterministic rules do), does not change risk scores, and is not proof of an attack.",
        "",
        "## Models",
        "",
        "| Version | Features | Threshold (validation) | Status |",
        "|---|---|---|---|",
    ]
    for cfg in MODEL_CONFIGS:
        mv = metrics["models"][cfg["version"]]
        lines.append(f"| `{cfg['version']}` | {cfg['feature_set']} ({len(cfg['features'])}) | "
                     f"{mv['threshold']} | {'default active' if cfg['version'] == metrics['default_active'] else 'rollback target'} |")
    lines += [
        "",
        "Isolation Forest, 100 trees, ψ = 256, seed-fixed; pure Python, JSON artifact pinned by SHA-256 "
        "(no pickle). Missing values are imputed with the training median **and** flagged.",
        "",
        "## Data and split",
        "",
        f"Synthetic range `{manifest['generator_version']}`, base seed {manifest['base_seed']}, "
        f"{len(manifest['runs'])} runs (captures) parsed by the production parser.",
        "",
        "| Split | Benign sessions | Anomalous sessions | Notes |",
        "|---|---|---|---|",
        f"| train | {split_counts['train']['benign']} | {split_counts['train']['anomalous']} | benign only |",
        f"| validation | {split_counts['validation']['benign']} | {split_counts['validation']['anomalous']} | "
        "threshold chosen here |",
        f"| dev-test | {split_counts['test']['benign']} | {split_counts['test']['anomalous']} | "
        "viewed during development (see log) |",
        f"| **holdout** | {split_counts['holdout']['benign']} | {split_counts['holdout']['anomalous']} | "
        "fresh seed, evaluated once; 2 unseen families, 1 unseen topology |",
        "",
        "Split by capture, never by session; the leakage checks in `ml_metrics.json` must pass or "
        "training aborts.",
        "",
        "## Holdout results (fresh seed, evaluated once)",
        "",
        "| Detector | Precision | Recall | F1 | FPR | PR-AUC |",
        "|---|---|---|---|---|---|",
        f"| Rules (critical/high) | {pct(rh['precision'])} | {pct(rh['recall'])} | {pct(rh['f1'])} | {pct(rh['fpr'])} | — |",
        f"| Rules (any medium+) | {pct(ra['precision'])} | {pct(ra['recall'])} | {pct(ra['f1'])} | {pct(ra['fpr'])} | — |",
        f"| `iforest-v1` | {pct(m1['precision'])} | {pct(m1['recall'])} | {pct(m1['f1'])} | {pct(m1['fpr'])} | {m1['pr_auc']} |",
        f"| `iforest-v2` | {pct(m2['precision'])} | {pct(m2['recall'])} | {pct(m2['f1'])} | {pct(m2['fpr'])} | {m2['pr_auc']} |",
        f"| `iforest-v2` OR rules (critical/high) | {pct(m2['union_with_rules_high']['precision'])} | "
        f"{pct(m2['union_with_rules_high']['recall'])} | {pct(m2['union_with_rules_high']['f1'])} | "
        f"{pct(m2['union_with_rules_high']['fpr'])} | — |",
        "",
        f"95% run-level bootstrap CI for `iforest-v2`: recall {m2['ci95_run_bootstrap']['recall']}, "
        f"FPR {m2['ci95_run_bootstrap']['fpr']}, F1 {m2['ci95_run_bootstrap']['f1']}. "
        f"FPR on topologies seen in training: {pct(m2['fpr_seen_topologies'])}.",
        "",
        f"Dev-test (seen during development, optimistic): v2 precision {pct(d2['precision'])}, recall "
        f"{pct(d2['recall'])}, FPR {pct(d2['fpr'])}, PR-AUC {d2['pr_auc']}.",
        "",
        "### Recall by anomaly family (holdout)",
        "",
        "| Family | Seen in validation? | n | Rules (crit/high) | v1 | v2 |",
        "|---|---|---|---|---|---|",
    ]
    seen = {"mitm_tls_relay", "starttls_strip", "downgrade_probe_burst"}
    for fam in FAMILIES:
        if fam not in m2["per_family_recall"]:
            continue
        lines.append(
            f"| {fam} | {'yes' if fam in seen else '**no (unseen)**'} | {m2['per_family_recall'][fam]['n']} | "
            f"{pct(rh['per_family_recall'].get(fam, {}).get('recall', 0.0))} | "
            f"{pct(m1['per_family_recall'][fam]['recall'])} | {pct(m2['per_family_recall'][fam]['recall'])} |")
    lines += [
        "",
        "### Benign false-positive rate by topology (holdout)",
        "",
        "| Topology | v2 FPR | Rules (any medium+) FPR |",
        "|---|---|---|",
    ]
    for topo, v in m2["benign_fpr_by_topology"].items():
        held = " (held out)" if topo == "wan-congested" else ""
        lines.append(f"| {topo}{held} | {pct(v['fpr'])} | {pct(ra['benign_fpr_by_topology'].get(topo, {}).get('fpr', 0.0))} |")
    lines += [
        "",
        f"Scoring latency (pure Python, this machine): p50 {m2['scoring_latency_us']['p50']} µs, "
        f"p95 {m2['scoring_latency_us']['p95']} µs per session.",
        "",
        "## Development log (what changed, and why)",
        "",
        "1. Single Isolation Forest over all features, threshold = max validation F1. Validation showed "
        "relay-latency sessions scoring below benign noise: one deviating feature among ~30 columns is "
        "rarely chosen for a split (masking). Kept as `iforest-v1`.",
        "2. Feature bagging by semantic view (timing / volume / protocol / context), max-combined.",
        "3. Max-F1 threshold rejected: probe bursts dominate validation F1 and pushed the threshold above "
        "every small family. Replaced by a Neyman-Pearson alert budget (validation benign FPR <= 2%).",
        "4. Context made client-server pair scoped (benign users of a probed server were flagged as "
        "collateral), each view calibrated to its training percentile, and a novelty guard added for "
        "zero-variance columns (an Isolation Forest cannot split on them, which hid PQC downgrades).",
        "",
        "Steps 1-4 were driven by validation diagnostics, but dev-test numbers were printed while "
        "iterating, so they are optimistic. The **holdout** split was generated afterwards from a new "
        "seed and evaluated once; it is the number to quote.",
        "",
        "## Reading these numbers honestly",
        "",
        "* The rule engine answers a different question (is this configuration non-compliant?). Its "
        "\"false positives\" here are mostly correct `KEX_CLASSICAL` findings on benign classical "
        "sessions; it is shown as the deterministic-only comparator the spec asks for, not as a "
        "competitor.",
        "* All data is synthetic. Timings, volumes and attack families are modelled. These results "
        "show the pipeline is leakage-free and that behavioural features carry signal the rules do "
        "not; they are **not** a claim about detection rates on a real mail estate.",
        "* The held-out `wan-congested` topology shows what happens when the network changes: FPR "
        "rises. Drift monitoring (`GET /api/v1/ml/drift`) exists for exactly this; retraining is "
        "offline, reviewed, and rolled out by registry version with one-click rollback.",
        "* A flag means *collect more evidence*. The agent's response is to request an authorized "
        "active probe, never to act.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261218)
    parser.add_argument("--holdout-seed", type=int, default=91827364)
    parser.add_argument("--trained-on", default="2026-12-18")
    parser.add_argument("--models-dir", type=Path, default=MODELS_DIR)
    parser.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    examples, manifest = build_dataset(args.seed, args.holdout_seed)
    gen_s = time.perf_counter() - t0
    manifest_bytes = canonical_bytes(manifest)
    manifest_sha = sha256_hex(manifest_bytes)
    leakage = leakage_checks(examples)
    test = [ex for ex in examples if ex.split == "test"]
    holdout = [ex for ex in examples if ex.split == "holdout"]

    metrics: dict[str, Any] = {
        "format": "cipheriq-ml-metrics/1",
        "trained_on": args.trained_on,
        "dataset_manifest_sha256": manifest_sha,
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "machine": platform.machine()},
        "leakage_checks": leakage,
        "baselines": {
            "rules_high": detector_report(holdout, [ex.rules_high for ex in holdout], None, args.seed),
            "rules_any": detector_report(holdout, [ex.rules_any for ex in holdout], None, args.seed),
        },
        "baselines_dev_test": {
            "rules_high": detector_report(test, [ex.rules_high for ex in test], None, args.seed),
            "rules_any": detector_report(test, [ex.rules_any for ex in test], None, args.seed),
        },
        "models": {},
        "default_active": "iforest-v2",
        "timings_s": {"generate_and_parse": round(gen_s, 2)},
    }

    registry_models = []
    args.models_dir.mkdir(parents=True, exist_ok=True)
    for cfg in MODEL_CONFIGS:
        t1 = time.perf_counter()
        artifact, model = train_model(cfg, examples, args.seed, args.trained_on, manifest_sha)
        dev_metrics = evaluate(model, examples, args.seed, "test")
        test_metrics = evaluate(model, examples, args.seed, "holdout")
        artifact["metrics"]["holdout"] = {
            k: test_metrics[k] for k in ("precision", "recall", "f1", "fpr", "fpr_seen_topologies", "pr_auc",
                                         "roc_auc", "seen_family_recall", "unseen_family_recall")
        }
        artifact["metrics"]["holdout"]["per_family_recall"] = test_metrics["per_family_recall"]
        artifact["metrics"]["baseline_rules_high"] = {
            k: metrics["baselines"]["rules_high"][k]
            for k in ("precision", "recall", "f1", "fpr", "per_family_recall")
            if k in metrics["baselines"]["rules_high"]
        }
        raw = canonical_bytes(artifact)
        final = parse_artifact(raw, expected_sha256=None, version=cfg["version"])
        assert final.threshold == model.threshold
        file_name = f"{cfg['version']}.json"
        (args.models_dir / file_name).write_bytes(raw)
        registry_models.append({
            "version": cfg["version"],
            "file": file_name,
            "sha256": sha256_hex(raw),
            "feature_set": cfg["feature_set"],
            "feature_count": len(cfg["features"]),
            "summary": cfg["summary"],
            "trained_on": args.trained_on,
            "threshold": model.threshold,
        })
        metrics["models"][cfg["version"]] = {
            "threshold": model.threshold,
            "validation": artifact["metrics"]["validation"],
            "holdout": test_metrics,
            "dev_test": dev_metrics,
            "artifact_sha256": sha256_hex(raw),
            "artifact_bytes": len(raw),
            "train_seconds": round(time.perf_counter() - t1, 2),
        }

    registry = {"format": REGISTRY_FORMAT, "default_active": "iforest-v2", "models": registry_models}
    write_json(args.models_dir / "registry.json", registry)
    write_json(args.results_dir / "ml_metrics.json", metrics)
    (args.results_dir / "ml_dataset_manifest.json").write_bytes(manifest_bytes)
    MODEL_CARD.parent.mkdir(parents=True, exist_ok=True)
    MODEL_CARD.write_text(model_card(metrics, manifest), encoding="utf-8")

    m2 = metrics["models"]["iforest-v2"]["holdout"]
    print(json.dumps({
        "rows": len(examples),
        "holdout_v2": {k: m2[k] for k in ("precision", "recall", "f1", "fpr", "fpr_seen_topologies", "pr_auc")},
        "holdout_v1": {k: metrics["models"]["iforest-v1"]["holdout"][k] for k in ("precision", "recall", "f1", "fpr", "fpr_seen_topologies", "pr_auc")},
        "rules_high": {k: metrics["baselines"]["rules_high"][k] for k in ("precision", "recall", "f1", "fpr")},
        "per_family_v2": {k: v["recall"] for k, v in m2["per_family_recall"].items()},
        "fpr_by_topology_v2": {k: v["fpr"] for k, v in m2["benign_fpr_by_topology"].items()},
        "thresholds": {k: v["threshold"] for k, v in metrics["models"].items()},
        "seconds": round(time.perf_counter() - t0, 1),
    }, indent=2))


if __name__ == "__main__":
    main()
