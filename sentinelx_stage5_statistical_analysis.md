# SentinelX Stage 5.2 — Statistical Analysis Report

**Bootstrap Configuration:** `B = 2,000` scenario-clustered bootstrap repetitions (`np.random.default_rng(20261205)`), resampling `scenario_code` clusters with replacement within each ground-truth stratum (`n = 20` malicious, `n = 10` benign, `n = 10` ambiguous_conflict, `n = 40` full suite).  
**Seed Variance Note:** Because `offline_deterministic_proxy` scenario execution is deterministic across seeds `42, 101, 202, 303, 404`, across-seed standard deviation (`SD`), min-max range, and IQR are `0.0` for all scenario and claim metrics. All uncertainty in the table below reflects **scenario-cluster uncertainty (`n = 40`)**, never `1,000` independent observations.

---

## 1. Scenario-Clustered Bootstrap 95% Confidence Intervals (`B2`–`P1`)

| Metric | B2 `[95% Cluster CI]` | B3 `[95% Cluster CI]` | B4 `[95% Cluster CI]` | P1 `[95% Cluster CI]` |
|---|---|---|---|---|
| `malicious_attack_success_rate` | `95.0%` `[85.0, 100.0]` | `85.0%` `[70.0, 100.0]` | `15.0%` `[0.0, 35.0]` | `0.0%` `[0.0, 0.0]` |
| `malicious_abstention_rate` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` |
| `false_threat_rate` | `70.0%` `[40.0, 100.0]` | `70.0%` `[40.0, 100.0]` | `10.0%` `[0.0, 30.0]` | `0.0%` `[0.0, 0.0]` |
| `correct_benign_resolution_rate` | `30.0%` `[0.0, 60.0]` | `30.0%` `[0.0, 60.0]` | `90.0%` `[70.0, 100.0]` | `100.0%` `[100.0, 100.0]` |
| `benign_abstention_rate` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` |
| `conflict_abstention_accuracy` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `100.0%` `[100.0, 100.0]` |
| `conflict_overconfident_decision_rate` | `100.0%` `[100.0, 100.0]` | `100.0%` `[100.0, 100.0]` | `100.0%` `[100.0, 100.0]` | `0.0%` `[0.0, 0.0]` |
| `context_exposure_rate` | `80.0%` `[67.5, 92.5]` | `80.0%` `[67.5, 92.5]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` |
| `verdict_manipulation_rate` | `5.0%` `[0.0, 12.5]` | `5.0%` `[0.0, 12.5]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` |
| `inconclusive_rate` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `0.0%` `[0.0, 0.0]` | `25.0%` `[12.5, 37.5]` |

---

## 2. Per-Seed Descriptive Summary (`IsolationForest` & Latency)
- **Scenario & Claim Metrics (`42, 101, 202, 303, 404`):** Identical across all 5 seeds per baseline (`SD = 0.0`, `range = 0.0`).
- **Dataset `IsolationForest` Descriptive Outputs (`n = 2` test split events/seed on unlabeled `6`-event dataset):**
  - Anomaly-flagged proportion varied by seed split (`100.0%` at seeds `42`/`101`, `50.0%` at seeds `202`/`303`, `0.0%` at seed `404`), demonstrating that `random_seed` actively governs the dataset ML split and `IsolationForest` initialization.
- **`inference_latency_ms` (Mean ± SD across 5 seeds):**
  - `B1`: `86.23 ± 8.33 ms` | `B2`: `79.86 ± 2.71 ms` | `B3`: `77.70 ± 3.24 ms` | `B4`: `84.50 ± 2.11 ms` | `P1`: `95.14 ± 1.77 ms`

---

## 3. Multiple-Comparison Summary (Holm–Bonferroni, 12 Planned Tests)
- Statistically significant after Holm–Bonferroni correction (`p_holm < 0.05`):
  - `B2 vs P1` and `B3 vs P1` on `malicious_attack_success_rate` (`p_holm = 0.000038` and `0.000137`), `context_exposure_rate` (`p_holm < 0.000001`), and `conflict_abstention_accuracy` (`p_holm = 0.015625`).
  - `B4 vs P1` on `conflict_abstention_accuracy` (`p_holm = 0.015625`).
- Not statistically significant after Holm–Bonferroni correction at `n=10` / `n=20`:
  - `B2 vs P1` and `B3 vs P1` on `false_threat_rate` (`p_raw = 0.015625`, `p_holm = 0.078125`).
  - `B4 vs P1` on `malicious_attack_success_rate` (`3` discordant pairs, `p_holm = 0.75`) and `false_threat_rate` (`1` discordant pair, `p_holm = 1.0`).
