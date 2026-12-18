# Benchmarks (QA-02)

Repeatable measurements for the Sprint 3 deliverables. Every result file records the code version, environment and seeds that produced it. **Numbers are copied into slides and docs only from these files, never typed by hand.**

| Benchmark | Produces | Status |
|---|---|---|
| ML anomaly engine (M04): held-out metrics vs deterministic rules | `results/ml_metrics.json`, `results/ml_dataset_manifest.json`, [model card](../../docs/ml/model-card.md) | **Run** 2026-12-18 (Windows 11, Python 3.13.7, about 85 s) |
| Crypto and mail overhead: 1 KiB, 1 MiB and 10 MiB attachments, PQC vs classical | `results/crypto_mail.json` | **Run** 2026-12-18 inside `endpoint-alice` container (`liboqs 0.12.0`, `cryptography 44.0.0`, Python `3.11.18`, 16 CPUs) |

## ML anomaly engine

```bash
cd backend
python -m ml_training.train          # writes app/ml_engine/models/*, the results here, docs/ml/model-card.md
```

It is deterministic: the same seeds give byte-identical artifacts and the same SHA-256 hashes. The training code needs only the standard library plus the backend's own parser, with no numpy or sklearn.

**Data.** Synthetic cyber-range runs. Each run is a real PCAP built with the `cyber-range/scenarios` packet builders and parsed by the **production** `pcap_parser`, so the features come from exactly the code that serves them.

| Split | Runs | Sessions | Anomalous | Use |
|---|---:|---:|---:|---|
| train | 16 | 859 | 0 | benign-only baseline |
| validation | 6 | 472 | 117 | threshold choice (≤ 2% benign FPR), seen families and topologies only |
| dev-test | 10 | 686 | 134 | viewed during development (disclosed in the model card) |
| **holdout** | 10 | 655 | 116 | fresh seed `91827364`, **evaluated once** after the design was frozen |

The test splits are grouped by run, so no capture contributes to two splits. They include two attack families that are never present before test (`hndl_bulk_harvest`, `pqc_downgrade`) and one held-out network (`wan-congested`). The leakage checks in `ml_metrics.json` must all be empty or false, with `train_contains_only_benign` true.

**Holdout result.** The bracketed figures are 95% CIs from a run-level bootstrap with 1,000 resamples.

| Detector | Recall | Precision | FPR (all) | FPR (known networks) | PR-AUC |
|---|---:|---:|---:|---:|---:|
| Rules, critical/high | 6.0% [0–13.6] | 70% | 0.6% | — | — |
| Rules, any finding | 46.6% | 17.0% | 48.8% | — | — |
| `iforest-v1` (single forest) | 82.8% | 50.0% | 17.8% | 5.7% | 0.83 |
| **`iforest-v2`** (per-view, calibrated) | **90.5% [77.0–98.1]** | **61.8%** | 12.1% | **2.8%** | **0.90** |

Recall by family for v2, with critical/high rules in brackets:

| Family | v2 recall (rules) |
|---|---|
| downgrade probe burst | 100% (0%) |
| STARTTLS strip | 100% (100%) |
| PQC downgrade, unseen | 100% (0%) |
| HNDL bulk harvest, unseen | 93% (0%) |
| TLS interception relay | 44% (0%) |

**How to read it.**
- The model adds detection exactly where configuration rules are blind: behaviour, timing and downgrade *events*.
- The rules remain the authority on compliance; the model never changes a risk score.
- The 46.5% false-positive rate on the unseen `wan-congested` network is reported on purpose. It shows why drift monitoring (PSI) and reviewed retraining are part of the lifecycle.
- These are synthetic-lab numbers. They demonstrate a leakage-free pipeline, not real-world detection rates.

## Crypto and mail overhead

The benchmark runs inside the endpoint image, which has liboqs. The results file is created by this run:

```bash
docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml run --rm \
  -v "$PWD/tests/benchmarks/results:/results" endpoint-alice \
  python benchmarks/bench_crypto_mail.py --out /results/crypto_mail.json
```

It measures, for 1 KiB, 1 MiB and 10 MiB synthetic attachments:
- `protect_mime` and `verify_and_open` latency (p50 and p95)
- the ML-KEM, AES-GCM and ML-DSA primitives on their own
- wire-size overhead and peak memory (tracemalloc)
- the same operations with classical X25519, AES-GCM and Ed25519 as a baseline

The environment (CPU, Python, liboqs and OpenSSL versions) is written into the file. Two limits were raised so that the 10 MiB case is actually deliverable:
- the envelope cap, to 24 MiB, in `endpoint/crypto_engine/envelope.py`
- Postfix `message_size_limit`, to 32 MiB, in `cyber-range/postfix/main.cf`

The double base64 encoding makes a 10 MiB attachment about 25.5 MB (`25,524,467` bytes) on the wire.

**Measured results (`results/crypto_mail.json`, `measured_at: 2026-12-17T23:02:57Z`, `liboqs 0.12.0`):**

| Attachment Size | Repeats | PQC `protect_mime` p50 / p95 | PQC `verify_and_open` p50 / p95 | Classical Seal / Open p50 | Plaintext MIME → Outer Wire MIME | Ratio | Fits Postfix (32 MiB) |
|---|---:|---:|---:|---:|---:|---:|:---:|
| **1 KiB** | 50 | `1.669 ms` / `2.009 ms` | `1.506 ms` / `1.660 ms` | `0.101 ms` / `0.134 ms` | `2,462 B` → `13,434 B` | `5.4565x` | Yes |
| **1 MiB** | 15 | `44.947 ms` / `46.837 ms` | `27.599 ms` / `28.996 ms` | `0.248 ms` / `0.278 ms` | `1,417,577 B` → `2,562,297 B` | `1.8075x` | Yes |
| **10 MiB** | 5 | `467.315 ms` / `1,663.682 ms` | `319.102 ms` / `851.004 ms` | `2.253 ms` / `2.238 ms` | `14,166,053 B` → `25,524,467 B` | `1.8018x` | Yes |

Fixed per-message crypto fields: `ephemeral_x25519_b64` = `44 B`, `ml_kem_ct_b64` = `1,452 B`, `signature_b64` (`ML-DSA-65`) = `4,412 B`. Native primitive operations (`ML-KEM-768 + X25519` encapsulate/decapsulate and `ML-DSA-65` sign/verify on 512 B) all run under `0.25 ms` p95; envelope latency at `1 MiB`–`10 MiB` is dominated by Python JSON/Base64 MIME serialization rather than PQC math.
