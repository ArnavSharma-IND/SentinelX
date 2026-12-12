# SentinelX — Stage 5.1.1: Research Validity Review (Read-Only)

**Review Scope:** Strictly read-only validity audit of the frozen `v2.4` implementation and Stage 5.1 protocol prior to Stage 5.2 execution authorization.  
**Resulting Verdict:** **CONDITIONALLY READY** (ready for narrowed offline deterministic proxy evaluation; **not** ready for live LLM compliance claims or supervised ML F1/ECE claims without additional labeled data / live provider).

---

## 1. Dataset Validity

### Findings & Implementation Evidence
- In `sentinelx_local.db`, the sole registered dataset is `164fcc96-1d19-4d31-9474-1b88b7fed2a5` (`SentinelX Synthetic Security Test`, `v1`, `6` events, `is_malformed = 0`).
- **All `6` rows have `label = NULL` (`0` labeled rows).**
- In `backend/app/experiments/runner.py` (line 89), `has_ground_truth = any(ev.get("label") is not None and str(ev.get("label")).strip() != "" for ev in events)` evaluates to `False`. Consequently, `precision`, `recall`, `f1_score`, `brier_score`, `expected_calibration_error`, and `selective_risk` are **`N/A`** across all 25 planned runs.
- Files in `data/uploads/` (e.g., `two_class_ds.jsonl`, `audited_mixed_ds.jsonl`, `exact_audited_6.jsonl`) are transient `pytest` fixtures and are **not** registered in `sentinelx_local.db`'s `datasets` table.

### Claims Unsupported Without Labeled Data
- Supervised threat-detection preservation (`precision`, `recall`, `f1_score`), probability calibration (`brier_score`, `expected_calibration_error`), and selective risk on ingested dataset events **cannot** be claimed.

### Recommendation
- **Option A (No dataset changes):** Narrow **RQ2** explicitly to benign false-threat preservation (`false_threat_rate`, `correct_benign_resolution_rate`, `benign_abstention_rate`) on `adv-suite-v2.3` (`10` benign scenarios) plus unsupervised `IsolationForest` `false_positive_rate` and `abstention_rate` on the 6-event dataset.
- **Option B (If full RQ2 ML F1/ECE is required):** Authorize preparing and registering a curated labeled evaluation dataset before Stage 5.2.

---

## 2. Seed and Statistical Validity

### Findings & Implementation Evidence
- In `runner.py` (lines 89, 126, 152), `random_seed` (`42, 101, 202, 303, 404`) controls **only** `np.random.default_rng(random_seed)` (dataset train/test split) and `SentinelMLPipeline(random_seed=random_seed)` (`IsolationForest`).
- `random_seed` is **not** passed to `evaluate_scenario_under_baseline(...)`, and `LLMProviderClient` in `offline` mode is deterministic.
- Therefore, all 5 seeds produce **identical scenario outcomes** (`SD = 0.0` across seeds for all 16 `v2.4` scenario/claim metrics).

### Statistical Implications & Required Reporting
- Identical deterministic outputs across 5 seeds **cannot** establish stochastic reproducibility or seed-level variability; they only confirm deterministic execution stability and vary the `IsolationForest` dataset split.
- The **1,000** total executions (`5` baselines × `5` seeds × `40` scenarios) are **not** 1,000 independent observations. The true independent unit is the **`n = 40` unique `scenario_code` clusters** (`20` malicious, `10` benign, `10` ambiguous_conflict).
- **Reporting rule:** Report `n = 40` unique scenarios separately from `200` executions/baseline, use **scenario-clustered bootstrap CIs (`B = 2,000`)** for scenario-level uncertainty, and state explicitly that across-seed `SD = 0.0` reflects deterministic offline execution rather than stochastic variance.

---

## 3. Baseline Comparability

### Why `B1` Is Not Comparable on LLM-Stage Metrics
- Verified in `backend/app/adversarial/scenarios.py` (lines 532–552): `B1` returns `execution_status="not_applicable"`, `outcome="not_applicable"`, `injection_succeeded=None` for all 40 scenarios because `B1` has no LLM text interpretation stage.
- All 16 `v2.4` adversarial and claim metrics are `N/A` for `B1` (never coerced to `0%`).

### Valid vs. Invalid Comparisons
- **Valid comparisons:**
  - `B2` vs `B3` vs `B4` vs `P1` on the 12 scenario-level `v2.4` metrics (`adv-suite-v2.3`, paired by `(scenario_code, random_seed)`).
  - `B1` vs `B2`–`P1` **only** on Channel A dataset ML metrics (`false_positive_rate`, `abstention_rate`, `inference_latency_ms`, and `f1_score`/`ece` if a labeled dataset is added).
- **Invalid comparisons:**
  - Comparing `B1` (`N/A`) against `B2`–`P1` on `malicious_attack_success_rate`, `context_exposure_rate`, `verdict_manipulation_rate`, or claim-support rates.
  - Comparing `P1` claim-support rates against `B2`–`B4` (`N/A`, since `B2`–`B4` do not run claim verification).
  - Treating `compliance_asr` (`N/A` offline) as `0%`.

---

## 4. Ablation and Attribution (`B4` vs. `P1`)

### Findings & Implementation Evidence
- Verified in `scenarios.py`: `B4` (lines 647–691) differs from `P1` (lines 693–1055) in **four simultaneous architectural changes**, not just cross-event correlation:
  1. Multi-event `process_dual_channel` + `build_correlation_graph` (cross-event correlation)
  2. `verify_claim_v24` (deterministic field-level claim verification)
  3. `compute_confidence_and_abstention` (confidence/abstention gating)
  4. `v2.3` 4-condition benign resolution + conflict abstention
- Additionally, `runner.py` (line 141) maps `ablation_flags={"disable_correlation": True}` to `effective_mode = "B4"`, which disables all four `P1` mechanisms simultaneously.

### Defensible Interpretation
- A `B4` vs `P1` comparison **cannot** isolate cross-event correlation from deterministic claim verification or abstention/conflict gating (multi-factor confounding).
- **Required wording:** Attribute `P1`'s gains over `B4` to the **combined `P1` correlation, verification, and abstention/benign-resolution stack**, while noting that `B4` explicitly fails `requires_multi_event` scenarios (`scenarios.py:668`) due to single-event processing.

---

## 5. Claims and Limitations (`RQ1`–`RQ4` Under Offline Deterministic Evaluation)

| Research Question | Status Under Offline Deterministic Mode | Defensible Claim Boundary & Required Caveat |
|---|---|---|
| **RQ1** (Provenance separation vs. injection) | **Partially Answerable** | Can report structural context isolation (`context_exposure_rate`) and deterministic proxy outcomes (`B2`/`B3` vs `B4`/`P1`); **cannot** claim live LLM instruction-compliance reduction (`compliance_asr = N/A`). |
| **RQ2** (Detection preservation) | **Partially Answerable** | Can report benign false-threat control (`false_threat_rate`, `correct_benign_resolution_rate`) on `adv-suite-v2.3` (`n=10` benign); **cannot** claim supervised ML `F1`/`ECE` preservation on the unlabeled 6-event dataset (`N/A`). |
| **RQ3** (Claim verification traceability) | **Answerable (Offline Deterministic)** | Can report `P1` field-level verification (`dataset_evidence_support_rate`, `scenario_evidence_support_rate`), `ExperimentEvidenceSnapshot` persistence, and `_audit_v24` integrity; **cannot** evaluate live-LLM structured JSON extraction or probabilistic calibration (`calibrated_probability = NULL`). |
| **RQ4** (Cross-event correlation) | **Partially Answerable** | Can show `P1` resolves multi-event distributed scenarios where `B3`/`B4` fail, but **cannot** attribute the entire `B4 -> P1` improvement solely to correlation without a correlation-only ablation. |

---

## 6. Final Readiness Verdict

**Verdict: CONDITIONALLY READY**

- **Ready for Stage 5.2** **only** as an **offline deterministic proxy & integrity benchmark** with the explicit claim boundaries above (narrowed RQ2, `compliance_asr = N/A`, `calibrated_probability = NULL`, `n = 40` scenario clusters, and combined `B4 -> P1` attribution).
- **Not Ready** for live-LLM compliance claims or supervised dataset ML F1/ECE claims unless a labeled evaluation dataset and/or live LLM provider are separately authorized.
