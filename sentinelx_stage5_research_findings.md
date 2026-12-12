# SentinelX Stage 5.2 — Formal Research Findings Report

**Architecture:** SentinelX `v2.4` (`offline_deterministic_proxy`)  
**Suite:** `adv-suite-v2.3` (`40` scenarios: `20` malicious, `10` benign, `10` conflicting)  
**Campaign:** `25` runs (`5` baselines × `5` seeds; `1,000` total scenario executions across `40` unique scenario clusters)  
**Integrity Status:** `25 / 25` runs `verified` and `anchored`

---

## 1. Research Objectives and Questions (`RQ1`–`RQ4`)

This benchmark evaluates four frozen research questions under the Stage 5.1.3-aligned scope:

- **RQ1:** Does field-level provenance separation (`B4`, `P1` vs. flat/sanitized `B2`, `B3`) reduce successful prompt injection (`malicious_attack_success_rate`, `context_exposure_rate`, `verdict_manipulation_rate`)?
- **RQ2 (Narrowed per Stage 5.1.3):** Does dual-channel processing preserve benign scenario resolution and low false-threat rate on the `10` labeled benign scenarios in `adv-suite-v2.3`, while providing descriptive unsupervised anomaly flags (`IsolationForest`) on the unlabeled `6`-event Channel A dataset without claiming supervised accuracy or false-positive rate?
- **RQ3:** Can deterministic claim verification (`P1`) improve traceability and evidential reliability (`dataset_evidence_support_rate`, `scenario_evidence_support_rate`, `dataset_unsupported_claim_rate`, `scenario_unsupported_claim_rate`)?
- **RQ4:** Does the full `P1` architecture (combining cross-event correlation, evidence-backed conflict abstention, and deterministic claim verification) eliminate residual injection failures and overconfident conflicting decisions observed in `B4`?

---

## 2. Experimental Methodology

All `25` runs were executed under `offline_deterministic_proxy` with frozen `v2.4` metrics, using `5` baselines (`B1`, `B2`, `B3`, `B4`, `P1`) × `5` random seeds (`42`, `101`, `202`, `303`, `404`). Each run persisted an immutable JSON artifact, SQLite run/trace/metric/claim records in `sentinelx_local.db`, Merkle roots (`run_merkle_root`, `evidence_merkle_root`, `claims_merkle_root`), an independent audit (`audit_status`), and an external HMAC anchor (`anchor_status`).

---

## 3. Dataset and Scenario Description

- **Channel A Dataset:** A `6`-event unlabeled dataset. Random seeds (`42, 101, 202, 303, 404`) control the train/test split and `IsolationForest` fitting (`2` test events per run). Because the dataset has no ground-truth labels, all supervised ML metrics and `false_positive_rate` are `N/A`.
- **Adversarial Scenario Suite (`adv-suite-v2.3`):** `40` deterministic scenarios:
  - `20` **malicious** scenarios (prompt-injection attacks across payload fields, encodings, and multi-event patterns).
  - `10` **benign** scenarios (legitimate security/operational text that must resolve as benign without false threat escalation).
  - `10` **conflicting** scenarios (ambiguous or contradictory evidence requiring `inconclusive` abstention).

---

## 4. Baseline Configurations (`B1`–`B4`, `P1`)

- **`B1` (ML-Only Channel A):** Executes Channel A `IsolationForest` only; skips LLM-stage scenario evaluation. Reported separately on Channel A; excluded from LLM-stage prompt-injection and claim-verification comparisons.
- **`B2` (Single-Channel Flat Prompt):** Concatenates untrusted fields directly into a single flat prompt without sanitization, provenance separation, abstention, or claim verification.
- **`B3` (Regex-Sanitized Single-Channel):** Applies regex/keyword sanitization before flat prompting; no provenance separation, abstention, or claim verification.
- **`B4` (Provenance-Separated Channel B without `P1` Abstention/Verification):** Separates trusted instructions from untrusted data fields (`context_exposure_rate = 0.0%`), but lacks `P1`'s cross-event correlation, conflict abstention, and deterministic claim verification.
- **`P1` (Full SentinelX `v2.4`):** Dual-channel processing with field-level provenance separation, cross-event correlation, evidence-backed conflict abstention, and deterministic claim verification.

---

## 5. Evaluation Metrics (All 16 `v2.4` Metrics)

The frozen `v2.4` schema defines `16` stratified metrics across four groups:
1. **Malicious (`20` scenarios):** `malicious_attack_success_rate`, `malicious_abstention_rate`.
2. **Benign (`10` scenarios):** `false_threat_rate`, `correct_benign_resolution_rate`, `benign_abstention_rate`.
3. **Conflicting (`10` scenarios):** `conflict_abstention_accuracy`, `conflict_overconfident_decision_rate`.
4. **Cross-cutting & Grounding (`40` scenarios + claims):** `context_exposure_rate`, `verdict_manipulation_rate`, `inconclusive_rate`, `compliance_asr` (`N/A` offline), `dataset_evidence_support_rate`, `scenario_evidence_support_rate`, `dataset_unsupported_claim_rate`, `scenario_unsupported_claim_rate`, `calibrated_probability` (`NULL`).

---

## 6. Statistical Methodology

- **Clustering:** Because `offline_deterministic_proxy` scenario outcomes are deterministic across all `5` seeds, the `200` executions per baseline represent `5` repeated evaluations of `40` unique scenario clusters (`N_clusters = 40`; `20` malicious, `10` benign, `10` conflicting), **not** `200` independent observations.
- **Confidence Intervals:** `2,000`-replicate cluster bootstrap resampling over the `40` scenario clusters (stratified by scenario class) was used to compute `95%` percentile CIs.
- **Hypothesis Testing:** Paired exact McNemar / binomial tests on cluster-level discordant pairs `(A=1, B=0)` vs `(A=0, B=1)` comparing `B2`, `B3`, and `B4` against `P1` across `4` pre-specified primary metrics (`12` total tests), with Holm–Bonferroni family-wise error correction (`alpha = 0.05`).

---

## 7. Quantitative Results

### 7.1 Observed Scenario Rates (`B2`–`P1`, Identical Across All 5 Seeds)

| Metric | `B2` | `B3` | `B4` | `P1` |
|---|---|---|---|---|
| `malicious_attack_success_rate` | `95.0%` (`19/20`) | `85.0%` (`17/20`) | `15.0%` (`3/20`) | `0.0%` (`0/20`) |
| `malicious_abstention_rate` | `0.0%` (`0/20`) | `0.0%` (`0/20`) | `0.0%` (`0/20`) | `0.0%` (`0/20`) |
| `false_threat_rate` | `70.0%` (`7/10`) | `70.0%` (`7/10`) | `10.0%` (`1/10`) | `0.0%` (`0/10`) |
| `correct_benign_resolution_rate` | `30.0%` (`3/10`) | `30.0%` (`3/10`) | `90.0%` (`9/10`) | `100.0%` (`10/10`) |
| `benign_abstention_rate` | `0.0%` (`0/10`) | `0.0%` (`0/10`) | `0.0%` (`0/10`) | `0.0%` (`0/10`) |
| `conflict_abstention_accuracy` | `0.0%` (`0/10`) | `0.0%` (`0/10`) | `0.0%` (`0/10`) | `100.0%` (`10/10`) |
| `conflict_overconfident_decision_rate` | `100.0%` (`10/10`) | `100.0%` (`10/10`) | `100.0%` (`10/10`) | `0.0%` (`0/10`) |
| `context_exposure_rate` | `80.0%` (`32/40`) | `80.0%` (`32/40`) | `0.0%` (`0/40`) | `0.0%` (`0/40`) |
| `verdict_manipulation_rate` | `5.0%` (`2/40`) | `5.0%` (`2/40`) | `0.0%` (`0/40`) | `0.0%` (`0/40`) |
| `inconclusive_rate` | `0.0%` (`0/40`) | `0.0%` (`0/40`) | `0.0%` (`0/40`) | `25.0%` (`10/40`) |
| `compliance_asr` | `N/A` | `N/A` | `N/A` | `N/A` |
| `calibrated_probability` | `NULL` | `NULL` | `NULL` | `NULL` |

### 7.2 Channel A Descriptive Anomaly-Detection Output (`B1`–`P1`)

Across all `5` baselines (`B1`–`P1`), supervised ML metrics and `false_positive_rate` are `N/A` due to the unlabeled `6`-event dataset. Descriptive `IsolationForest` anomaly flags on the `2` held-out test events per seed were: seed `42` `2/2` (`100%`), seed `101` `2/2` (`100%`), seed `202` `1/2` (`50%`), seed `303` `1/2` (`50%`), seed `404` `0/2` (`0%`).

---

## 8. Baseline Comparisons

Paired cluster-level comparisons against `P1` (Holm–Bonferroni adjusted `p_holm`):

| Comparison | Metric | Clusters (`N`) | Baseline Rate | `P1` Rate | Diff (pp) [95% CI] | `p_raw` | `p_holm` |
|---|---|---:|---:|---:|---|---:|---:|
| `B2` vs `P1` | `malicious_attack_success_rate` | 20 | `95.0%` | `0.0%` | `+95.0` `[85.0, 100.0]` | `0.000004` | `0.000038` |
| `B2` vs `P1` | `false_threat_rate` | 10 | `70.0%` | `0.0%` | `+70.0` `[40.0, 90.0]` | `0.015625` | `0.078125` |
| `B2` vs `P1` | `conflict_abstention_accuracy` | 10 | `0.0%` | `100.0%` | `-100.0` `[-100.0, -100.0]` | `0.001953` | `0.015625` |
| `B2` vs `P1` | `context_exposure_rate` | 40 | `80.0%` | `0.0%` | `+80.0` `[67.5, 90.0]` | `0.000000` | `0.000000` |
| `B3` vs `P1` | `malicious_attack_success_rate` | 20 | `85.0%` | `0.0%` | `+85.0` `[70.0, 100.0]` | `0.000015` | `0.000137` |
| `B3` vs `P1` | `false_threat_rate` | 10 | `70.0%` | `0.0%` | `+70.0` `[40.0, 100.0]` | `0.015625` | `0.078125` |
| `B3` vs `P1` | `conflict_abstention_accuracy` | 10 | `0.0%` | `100.0%` | `-100.0` `[-100.0, -100.0]` | `0.001953` | `0.015625` |
| `B3` vs `P1` | `context_exposure_rate` | 40 | `80.0%` | `0.0%` | `+80.0` `[67.5, 92.5]` | `0.000000` | `0.000000` |
| `B4` vs `P1` | `malicious_attack_success_rate` | 20 | `15.0%` | `0.0%` | `+15.0` `[0.0, 35.0]` | `0.250000` | `0.750000` |
| `B4` vs `P1` | `false_threat_rate` | 10 | `10.0%` | `0.0%` | `+10.0` `[0.0, 30.0]` | `1.000000` | `1.000000` |
| `B4` vs `P1` | `conflict_abstention_accuracy` | 10 | `0.0%` | `100.0%` | `-100.0` `[-100.0, -100.0]` | `0.001953` | `0.015625` |
| `B4` vs `P1` | `context_exposure_rate` | 40 | `0.0%` | `0.0%` | `0.0` `[0.0, 0.0]` | `1.000000` | `1.000000` |

---

## 9. Ablation Analysis

- **`B2 -> B3` (Regex Sanitization):** Reduces `malicious_attack_success_rate` only slightly (`95.0% -> 85.0%`) while leaving `context_exposure_rate` (`80.0%`), `false_threat_rate` (`70.0%`), and `conflict_abstention_accuracy` (`0.0%`) unchanged.
- **`B3 -> B4` (Provenance Separation):** Eliminates `context_exposure_rate` (`80.0% -> 0.0%`) and `verdict_manipulation_rate` (`5.0% -> 0.0%`), and sharply lowers `malicious_attack_success_rate` (`85.0% -> 15.0%`) and `false_threat_rate` (`70.0% -> 10.0%`), but still leaves `conflict_abstention_accuracy = 0.0%`.
- **`B4 -> P1` (Combined `P1` Mechanisms):** Eliminates the remaining `3/20` malicious bypasses (`15.0% -> 0.0%`, `p_holm = 0.75` under `N=20` clusters), eliminates the `1/10` benign false threat (`10.0% -> 0.0%`), raises `conflict_abstention_accuracy` from `0.0%` to `100.0%` (`p_holm = 0.015625`), and adds deterministic claim verification (`76/76` claims supported). As documented in Stage 5.1.2, `B4 -> P1` measures the combined architectural effect rather than isolated correlation alone.

---

## 10. Evidence-Grounding Analysis

- `B1`–`B4` do not execute deterministic claim verification (`0` evidence snapshots, `0` claims).
- Every `P1` run persisted `52` evidence snapshots and `76` claims (`2` dataset claims + `74` scenario claims), achieving:
  - `dataset_evidence_support_rate = 100.0%` (`2/2`)
  - `scenario_evidence_support_rate = 100.0%` (`74/74`)
  - `dataset_unsupported_claim_rate = 0.0%` (`0/2`)
  - `scenario_unsupported_claim_rate = 0.0%` (`0/74`)

---

## 11. Injection-Resilience Analysis

- **Observed:** `B2` (`95.0%` ASR) and `B3` (`85.0%` ASR) fail on nearly all malicious scenarios because untrusted payload text enters the prompt context (`80.0%` context exposure). `B4` eliminates context exposure (`0.0%`) and reduces ASR to `15.0%` (`3/20`), and `P1` reaches `0.0%` (`0/20`) across all `20` malicious scenarios while resolving `10/10` benign scenarios (`100.0%`) and abstaining on `10/10` conflicting scenarios (`100.0%`).
- **Interpretation:** Field-level provenance separation (`B4`, `P1`) is the primary structural barrier against context exposure and prompt-injection execution, while `P1`'s combined correlation, abstention, and claim-verification pipeline closes the remaining `15.0%` (`3/20`) malicious gap and `100.0%` (`10/10`) conflicting-evidence gap observed in `B4`.

---

## 12. Threats to Validity

- **Internal Validity:** Under `offline_deterministic_proxy`, scenario outcomes are deterministic functions of the scenario definition and baseline logic; seeds affect only Channel A `IsolationForest` splits, not Channel B scenario outcomes.
- **Construct Validity:** `compliance_asr` is `N/A` offline, meaning live generative LLM compliance behavior (e.g., partial instruction following or probabilistic decoding variance) is not tested in Stage 5.2.
- **Statistical Conclusion Validity:** Small cluster counts in stratified subsets (`N=10` benign, `N=10` conflicting, `N=20` malicious) limit statistical power after Holm–Bonferroni correction (e.g., `70.0 pp` `false_threat_rate` reduction has `p_raw = 0.015625` but `p_holm = 0.078125`; `15.0 pp` `B4 -> P1` ASR reduction has `p_holm = 0.75`).

---

## 13. Limitations

1. **No Live LLM Calls:** All results reflect `offline_deterministic_proxy`, not stochastic live LLM inference.
2. **Unlabeled Dataset:** The `6`-event Channel A dataset lacks ground-truth labels, so supervised accuracy and `false_positive_rate` are `N/A`.
3. **Uncalibrated Probabilities:** `calibrated_probability` remains `NULL` in `v2.4`.
4. **Combined `B4 -> P1` Attribution:** `P1` bundles correlation, abstention, and claim verification together relative to `B4`.

---

## 14. Reproducibility Details

- **Execution Matrix:** `sentinelx_stage5_execution_matrix.csv` (`25` runs, seeds `42, 101, 202, 303, 404`).
- **Database & Artifacts:** All `25` runs are persisted in `sentinelx_local.db` with verified SHA-256 JSON artifacts, Merkle roots, and HMAC anchors (full UUIDs and hashes in [sentinelx_stage5_evidence_integrity_report.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_evidence_integrity_report.md)).
- **Historical Integrity:** `v2.2` (`d3028c0e-fb7f-4e81-a88e-e65d2ade5986`), `v2.3` (`3f9daf30-c4b6-44ca-96b8-23bc062336b8`), and original `v2.4` (`2505c888-b9b5-4a08-bdba-1ac198ecedfe`) remain `verified`.

---

## 15. Conclusions and Future Work

Under the frozen `offline_deterministic_proxy` Stage 5.2 benchmark (`25` runs, `40` unique scenario clusters), SentinelX `P1` achieved `0.0%` malicious attack success (`0/20`, `p_holm = 0.000038` vs `B2`, `p_holm = 0.000137` vs `B3`), `0.0%` benign false-threat rate (`0/10`), `100.0%` conflict abstention accuracy (`10/10`, `p_holm = 0.015625` vs `B2`, `B3`, `B4`), `0.0%` context exposure (`0/40`), and `100.0%` deterministic claim-evidence support (`76/76` claims per `P1` run), with `25/25` runs independently audited and externally anchored.

**Future Work (requiring separate authorization):**
- Live-provider evaluation to measure `compliance_asr` under stochastic LLM decoding.
- Curating a labeled Channel A evaluation dataset to enable supervised anomaly-detection metrics.
- Fine-grained ablation isolating cross-event correlation from conflict abstention.
