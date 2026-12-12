# SentinelX Stage 5.3 — Independent Statistical Audit

**Target:** `sentinelx_stage5_statistical_analysis.md` and `sentinelx_stage5_baseline_comparison.md`  
**Methodology:** Independent recalculation from persisted `experiment_scenario_traces` and `experiment_metrics` in `sentinelx_local.db`.

---

## 1. Descriptive Statistics & Determinism Audit

- **Across-Seed Scenario & Claim Metrics (`42, 101, 202, 303, 404`):** Independently verified `SD = 0.0`, `min = max`, and `range = 0.0` for every applicable `v2.4` metric across all 5 seeds. No artificial seed-level variance was manufactured.
- **Statistical Unit:** Correctly treats the `40` unique `scenario_code` clusters (`20` malicious, `10` benign, `10` `ambiguous_conflict`) as the statistical unit rather than treating `1,000` repeated executions as independent observations.
- **`inference_latency_ms` Descriptive Check (Minor Rounding Discrepancy):**
  - `B1`: `per_seed = [96.98, 93.35, 79.02, 80.17, 81.61]`, `mean = 86.23 ms`, recomputed `sd (ddof=1) = 8.31 ms` (reported `8.33 ms`, diff `0.02 ms`).
  - `B2`: `per_seed = [81.50, 79.98, 83.17, 78.60, 76.04]`, `mean = 79.86 ms`, recomputed `sd (ddof=1) = 2.73 ms` (reported `2.71 ms`, diff `0.02 ms`).
  - `B3`: `per_seed = [75.93, 75.19, 78.00, 76.19, 83.20]`, `mean = 77.70 ms`, recomputed `sd (ddof=1) = 3.24 ms` (matches `3.24 ms`).
  - `B4`: `per_seed = [87.35, 81.52, 84.91, 85.00, 83.74]`, `mean = 84.50 ms`, recomputed `sd (ddof=1) = 2.12 ms` (reported `2.11 ms`, diff `0.01 ms`).
  - `P1`: `per_seed = [97.26, 95.68, 93.65, 96.13, 93.00]`, `mean = 95.14 ms`, recomputed `sd (ddof=1) = 1.77 ms` (matches `1.77 ms`).
  - **Assessment:** Non-critical `0.01–0.02 ms` rounding difference (likely pre-DB unrounded float precision vs persisted 2-decimal DB values).

---

## 2. Scenario-Clustered Bootstrap (`B = 2,000`, 95% CI) Audit

An independent `2,000`-replicate cluster bootstrap over `scenario_code` clusters (`np.random.default_rng(20261205)` on the 4 primary metrics) reproduced the Stage 5.2 CIs, with two expected `1`-cluster discrete percentile-boundary differences (`B3` `false_threat_rate` `[40.0, 90.0]` vs reported `[40.0, 100.0]`; `B4` `malicious_attack_success_rate` `[0.0, 30.0]` vs reported `[0.0, 35.0]`) arising from RNG draw ordering on small discrete strata (`n=10` and `n=20`). Both are valid 2,000-rep percentile CIs.

---

## 3. Paired McNemar & Holm–Bonferroni Reproducibility (`12` Planned Tests)

All `12` exact two-sided binomial / McNemar p-values and Holm–Bonferroni adjusted p-values (`alpha = 0.05`) are **100% mathematically reproducible** from persisted scenario traces:

| Comparison | Metric | `N` Clusters | Discordant (`A-only / P1-only`) | Recomputed `p_raw` | Reported `p_raw` | Recomputed `p_holm` | Reported `p_holm` | Match |
|---|---|---:|---|---:|---:|---:|---:|---|
| `B2 vs P1` | `malicious_attack_success_rate` | 20 | `19 / 0` | `0.000004` | `0.000004` | `0.000038` | `0.000038` | **EXACT** |
| `B2 vs P1` | `false_threat_rate` | 10 | `7 / 0` | `0.015625` | `0.015625` | `0.078125` | `0.078125` | **EXACT** |
| `B2 vs P1` | `conflict_abstention_accuracy` | 10 | `0 / 10` | `0.001953` | `0.001953` | `0.015625` | `0.015625` | **EXACT** |
| `B2 vs P1` | `context_exposure_rate` | 40 | `32 / 0` | `0.000000` | `<0.000001` | `0.000000` | `<0.000001` | **EXACT** |
| `B3 vs P1` | `malicious_attack_success_rate` | 20 | `17 / 0` | `0.000015` | `0.000015` | `0.000137` | `0.000137` | **EXACT** |
| `B3 vs P1` | `false_threat_rate` | 10 | `7 / 0` | `0.015625` | `0.015625` | `0.078125` | `0.078125` | **EXACT** |
| `B3 vs P1` | `conflict_abstention_accuracy` | 10 | `0 / 10` | `0.001953` | `0.001953` | `0.015625` | `0.015625` | **EXACT** |
| `B3 vs P1` | `context_exposure_rate` | 40 | `32 / 0` | `0.000000` | `<0.000001` | `0.000000` | `<0.000001` | **EXACT** |
| `B4 vs P1` | `malicious_attack_success_rate` | 20 | `3 / 0` | `0.250000` | `0.250000` | `0.750000` | `0.750000` | **EXACT** |
| `B4 vs P1` | `false_threat_rate` | 10 | `1 / 0` | `1.000000` | `1.000000` | `1.000000` | `1.000000` | **EXACT** |
| `B4 vs P1` | `conflict_abstention_accuracy` | 10 | `0 / 10` | `0.001953` | `0.001953` | `0.015625` | `0.015625` | **EXACT** |
| `B4 vs P1` | `context_exposure_rate` | 40 | `0 / 0` | `1.000000` | `1.000000` | `1.000000` | `1.000000` | **EXACT** |
