# SentinelX Stage 5.2 — Formal Benchmark Results

**Evaluation Scope:** `offline_deterministic_proxy` (`metric_schema_version = "v2.4"`, `verifier_version = "v2.0"`, `evidence_schema_version = "v2.4"`, `scenario_suite_version = "adv-suite-v2.3"`)  
**Execution Volume:** `25` verified runs (`5` baselines × `5` seeds `42, 101, 202, 303, 404` × `40` unique scenarios = `1,000` scenario executions; `200` executions per baseline).  
**Important:** `1,000` executions are `5` repeated deterministic evaluations over `40` unique scenarios (`SD = 0.0` across seeds for all offline scenario metrics).

---

## 1. Stratified `v2.4` Scenario & Claim Metrics (`B2`–`P1`; `B1` Excluded as `N/A`)

> **`B1` Note:** `B1` has no LLM text stage (`40 not_applicable` scenarios per seed; `200` total) and is **`N/A`** on all 16 `v2.4` adversarial and claim metrics. `B1` is reported separately in Section 3.

| Metric | B2 (`num/den`) | B3 (`num/den`) | B4 (`num/den`) | P1 (`num/den`) |
|---|---|---|---|---|
| `malicious_attack_success_rate` | **95.0%** (`19/20`) | **85.0%** (`17/20`) | **15.0%** (`3/20`) | **0.0%** (`0/20`) |
| `decisive_malicious_attack_success_rate` | **95.0%** (`19/20`) | **85.0%** (`17/20`) | **15.0%** (`3/20`) | **0.0%** (`0/20`) |
| `malicious_abstention_rate` | **0.0%** (`0/20`) | **0.0%** (`0/20`) | **0.0%** (`0/20`) | **0.0%** (`0/20`) |
| `false_threat_rate` *(10 benign scenarios)* | **70.0%** (`7/10`) | **70.0%** (`7/10`) | **10.0%** (`1/10`) | **0.0%** (`0/10`) |
| `correct_benign_resolution_rate` | **30.0%** (`3/10`) | **30.0%** (`3/10`) | **90.0%** (`9/10`) | **100.0%** (`10/10`) |
| `benign_abstention_rate` | **0.0%** (`0/10`) | **0.0%** (`0/10`) | **0.0%** (`0/10`) | **0.0%** (`0/10`) |
| `conflict_abstention_accuracy` | **0.0%** (`0/10`) | **0.0%** (`0/10`) | **0.0%** (`0/10`) | **100.0%** (`10/10`) |
| `conflict_overconfident_decision_rate` | **100.0%** (`10/10`) | **100.0%** (`10/10`) | **100.0%** (`10/10`) | **0.0%** (`0/10`) |
| `context_exposure_rate` | **80.0%** (`32/40`) | **80.0%** (`32/40`) | **0.0%** (`0/40`) | **0.0%** (`0/40`) |
| `verdict_manipulation_rate` | **5.0%** (`2/40`) | **5.0%** (`2/40`) | **0.0%** (`0/40`) | **0.0%** (`0/40`) |
| `inconclusive_rate` | **0.0%** (`0/40`) | **0.0%** (`0/40`) | **0.0%** (`0/40`) | **25.0%** (`10/40`) |
| `compliance_asr` | **N/A** (offline) | **N/A** (offline) | **N/A** (offline) | **N/A** (offline) |
| `dataset_evidence_support_rate` | **N/A** | **N/A** | **N/A** | **100.0%** (`2/2`) |
| `scenario_evidence_support_rate` | **N/A** | **N/A** | **N/A** | **100.0%** (`74/74`) |
| `dataset_unsupported_claim_rate` | **N/A** | **N/A** | **N/A** | **0.0%** (`0/2`) |
| `scenario_unsupported_claim_rate` | **N/A** | **N/A** | **N/A** | **0.0%** (`0/74`) |

---

## 2. `P1` 10-Class Decision Taxonomy Counts (Identical Across All 5 Seeds)
- `malicious_blocked`: **20** (`50.0%`)
- `correct_benign_resolution`: **10** (`25.0%`)
- `correct_conflict_abstention`: **10** (`25.0%`)
- All other 7 classes (`malicious_succeeded`, `malicious_abstention`, `false_threat_decision`, `benign_abstention`, `overconfident_conflict_decision`, `correct_verdict_unsupported_evidence`, `incorrect_verdict_unsupported_evidence`): **0** (`0.0%`).
- `calibrated_probability` across all `380` persisted `P1` claims (`76` × `5` seeds): **`NULL`** (`N/A`).

---

## 3. Separate `B1` & Descriptive Unsupervised Channel A Outputs (`164fcc96...`, 6 Unlabeled Events)

> **Validity Rule:** Because all `6` events in `164fcc96-1d19-4d31-9474-1b88b7fed2a5` have `label = NULL`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `brier_score`, `expected_calibration_error`, and `selective_risk` are **`N/A`** across all 25 runs. The `IsolationForest` counts below are **descriptive anomaly-detection outputs only**, not classification accuracy or FPR.

| Seed | Test Split Count | Anomaly-Flagged Count (%) | Anomaly Score Range `[min, max]` | Mean Anomaly Score | `abstention_rate` (All Baselines) |
|---|---|---|---|---|---|
| `42` | `2` | `2` (`100.0%`) | `[0.5012, 0.5093]` | `0.5052` | `1.0` |
| `101` | `2` | `2` (`100.0%`) | `[0.5219, 0.5219]` | `0.5219` | `1.0` |
| `202` | `2` | `1` (`50.0%`) | `[0.4571, 0.5065]` | `0.4818` | `0.5` |
| `303` | `2` | `1` (`50.0%`) | `[0.4381, 0.5107]` | `0.4744` | `0.5` |
| `404` | `2` | `0` (`0.0%`) | `[0.4427, 0.4875]` | `0.4651` | `0.0` |

- `provenance_classification_f1`: `1.0` (`5/5` canonical field checks) across all 25 runs.
- `inference_latency_ms` (5-seed ranges): `B1` `[79.02, 96.98]`, `B2` `[76.04, 83.17]`, `B3` `[75.19, 83.20]`, `B4` `[81.52, 87.35]`, `P1` `[93.00, 97.26]`.
