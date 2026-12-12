# SentinelX Stage 5 — Statistical Analysis Plan & Reporting Structure

---

## 1. Handling Repeated Seeds & Avoiding Pseudoreplication
- The 25-run design (`5` baselines × `5` seeds × `40` scenarios = `1,000` executions) evaluates the **same 40 unique scenarios** five times per baseline.
- Treating all `200` executions per baseline as independent observations would constitute **pseudoreplication** and artificially narrow confidence intervals.
- **Mandatory rule:** Unique scenario counts (`n = 40` total; `20` malicious, `10` benign, `10` ambiguous_conflict) are always reported separately from total repeated executions (`200` per baseline; `1,000` overall).
- **Seed semantics:** `random_seed` (`42, 101, 202, 303, 404`) varies dataset train/test splitting and `IsolationForest` initialization only; offline deterministic scenario outcomes are identical across all 5 seeds (`SD = 0.0`). Identical offline seed outputs demonstrate deterministic stability, not stochastic reproducibility.

---

## 2. Descriptive Statistics
For every applicable metric and baseline (`B1`–`B4`, `P1`):
- Per-seed values (`42, 101, 202, 303, 404`)
- Mean, sample standard deviation (`ddof=1`), minimum, maximum, range, and exact numerators/denominators.
- **Deterministic Offline Note:** Under `offline_deterministic_proxy`, scenario-suite outcomes are deterministic across seeds, so per-seed SD for scenario metrics is `0.0` (uncertainty is scenario-level, not seed-level). Seed-level variability applies to dataset ML splits (`IsolationForest` / `train_split_ratio=0.7`), `inference_latency_ms`, and any future stochastic live-LLM runs.

---

## 3. Scenario-Clustered Bootstrap Confidence Intervals (95%)
- **Cluster unit:** `scenario_code` (`40` clusters total; stratified by ground-truth subset `20` malicious, `10` benign, `10` ambiguous_conflict).
- **Bootstrap repetitions:** `B = 2,000` (with fixed RNG seed for reproducibility of the bootstrap itself).
- **Resampling algorithm:**
  1. In each bootstrap replicate, sample `K` scenario clusters **with replacement** within the metric's ground-truth stratum (`K = 20` for malicious metrics, `K = 10` for benign/conflict metrics, `K = 40` for full-suite metrics).
  2. Include all 5 seed observations belonging to each sampled `scenario_code` cluster, preserving within-scenario correlation.
  3. Compute the replicate metric rate; take the `2.5th` and `97.5th` percentiles as the 95% scenario-clustered bootstrap CI.

---

## 4. Paired Comparative Analysis, Exclusions & Attribution Rules
- **`B1` exclusion & separate reporting:** `B1` has no LLM text stage (`N/A` on all 16 `v2.4` scenario/claim metrics) and is **excluded** from LLM-stage prompt-injection and claim-verification comparisons. `B1` is reported **separately** on descriptive unsupervised Channel A outputs (`abstention_rate`, anomaly-flagged proportion, anomaly-score distribution, `inference_latency_ms`; all supervised metrics including `precision`, `recall`, `f1_score`, `false_positive_rate`, `brier_score`, `expected_calibration_error`, and `selective_risk` are **`N/A`** on the unlabeled 6-event dataset).
- **`B4` vs `P1` combined-stack attribution:** `P1` differs from `B4` across four simultaneous mechanisms (multi-event correlation, `verify_claim_v24`, `compute_confidence_and_abstention`, and `v2.3` 4-condition benign/conflict handling). Comparisons between `B4` and `P1` must be interpreted as the **combined effect** of these mechanisms, not isolated correlation.
- **Paired unit (`B2`–`P1`):** Matched by `(scenario_code, random_seed)` across `B2`, `B3`, `B4`, and `P1`.
- **Effect sizes:** Report both absolute difference (`Δ = Rate_A - Rate_B` in percentage points) and relative reduction where baseline > 0, with **95% paired scenario-clustered bootstrap CIs** on `Δ`.
- **Hypothesis testing:**
  - For binary per-scenario outcomes within a deterministic seed (or scenario-averaged binary/proportion outcomes across the 40 clusters), use **exact McNemar's test** (paired binary outcomes) or **paired permutation / Wilcoxon signed-rank test** over scenario-cluster averages (`n = 40` or stratum `n = 20 / 10`).
  - **Multiple-comparison correction:** Apply **Holm–Bonferroni** adjustment across the family of planned baseline comparisons per research question (`RQ1`–`RQ4`).
  - **Zero-variance boundary:** When a metric has `0%` vs `0%` or `0` discordant pairs, do not report fabricated p-values; report `0` discordant pairs and descriptive equivalence.
  - Explicitly state that `compliance_asr` remains `N/A` offline and `calibrated_probability` remains `NULL`.
  - Clearly separate **observed descriptive counts**, **inferential statistical tests**, **interpretations**, and **limitations**.

---

## 5. Final Research Report Structure (15 Sections)
The Stage 5 final research report must follow this exact 15-section structure and respect all Stage 5.1.1 claim boundaries (narrowed RQ2, `N/A` supervised ML metrics, `compliance_asr = N/A`, `calibrated_probability = NULL`, `B1` separate Channel A reporting, and combined `B4 -> P1` attribution):
1. Research objectives and questions (`RQ1`–`RQ4`)
2. Experimental methodology
3. Dataset and scenario description
4. Baseline configurations (`B1`–`B4`, `P1`)
5. Evaluation metrics (all 16 `v2.4` metrics)
6. Statistical methodology
7. Quantitative results
8. Baseline comparisons
9. Ablation analysis
10. Evidence-grounding analysis
11. Injection-resilience analysis
12. Threats to validity
13. Limitations
14. Reproducibility details
15. Conclusions and future work
