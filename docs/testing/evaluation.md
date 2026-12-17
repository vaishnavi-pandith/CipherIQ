# Evaluation and research methodology

Use fixed seeds, pinned versions, labelled scenario manifest, documented machine resources, repeat runs and publish raw aggregated results without sensitive data. Compare to baselines under equal corpus/model/budget. Initial targets below are proposed lab goals and require calibration; not actual measurements.

| Area | Metrics / baseline | Initial target or gate |
|---|---|---|
| Forensics | protocol and negotiated field precision/recall, reconstruction rate, unknown correctness | 100% expected deterministic labels on core curated fixtures; report broader test accuracy |
| Risk | rule coverage, severity agreement, false negatives, confidence coverage | critical violations never hidden; all unknowns explicit |
| Crypto | p50/p95 encrypt/decrypt/sign/verify latency; bytes overhead vs original MIME; memory by attachment size | all reviewed test vectors and integrity cases pass; benchmark 1 KiB, 1 MiB, 10 MiB synthetic |
| Mail | delivery rate, retry outcomes, queue delay | successful required lab round trips; fail closed cases pass |
| ML | precision, recall, F1, false-positive rate, PR-AUC; deterministic-only comparator | publish held-out metrics and confidence intervals where possible; no invented universal threshold |
| GraphRAG | recall@k, MRR, path correctness, citation entailment, answer completeness, latency, tokens vs vector-only | outperform or explain tradeoffs on multi-hop set; exact facts and tenant scope pass |
| Agents | task completion, correct tool selection, supported findings, policy-denial rate, retry budget, latency/cost vs fixed workflow | 100% negative authorization tests; all six roles on reference run |
| Remediation | verified successes / attempted actions, partial/unknown counts, false-success rate | no false success on core negative fixtures |
| Platform | ingest throughput, p95 API latency, queue/graph lag, concurrency, restore RPO/RTO | provisional lab p95 read <500 ms at 10 concurrent users excluding large jobs; graph lag <60 s under nominal load; validate or revise |

GraphRAG experiment: curate at least 30 proposed questions spanning single-hop documentation, exact identifier search, multi-hop impact, prerequisites and evidence citations; include unanswerable and unauthorized cases. Human-annotate relevant source IDs and path/answer. Run vector-only vs full-text vs hybrid graph with same embeddings and model; compare retrieval quality and answer grounding, not only LLM fluency. ML experiment: group split by capture/scenario, no duplicated sessions across partitions. Record synthetic-data caveat, class imbalance and drift. Crypto experiment: compare classical-only transport baseline and application hybrid mode; report transport separately, not a fabricated quantum attack demo. Record cost and failure handling.
