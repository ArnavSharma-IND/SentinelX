# SentinelX Stage 5.3 — Independent Metric Recalculation Audit

**Audit Scope:** All `16` frozen `v2.4` metrics × `25` formal runs (`400` metric evaluations) recomputed directly from persisted `experiment_scenario_traces` and `experiment_claim_records` in `sentinelx_local.db`.  
**Discrepancies Found:** **`0`** (`0` value mismatches, `0` applicability mismatches, `0` missing metrics).

---

## 1. Recalculation & Applicability Verification (`B2`–`P1`; `B1` Separate)

- **`B1` (`5` runs):** All `40` scenario traces per run have `outcome = "not_applicable"`. All `16` `v2.4` LLM-stage/claim metrics have `is_applicable = False` (`N/A`), **not** coerced to `0.0`.
- **`compliance_asr`:** `is_applicable = False` (`N/A`) across all `25` runs under `offline_deterministic_proxy`.
- **`calibrated_probability`:** `NULL` across all `380` persisted `P1` claim records (`76` × `5` runs).
- **Failed / Skipped Outcomes:** `0` failed and `0` skipped scenario traces across all `1,000` executions (`1,000 / 1,000` `execution_status = "completed"`).

| # | `v2.4` Metric | `B2` Recomputed (`num/den`, Wilson 95% CI) | `B3` Recomputed (`num/den`, Wilson 95% CI) | `B4` Recomputed (`num/den`, Wilson 95% CI) | `P1` Recomputed (`num/den`, Wilson 95% CI) | DB Match |
|---:|---|---|---|---|---|---|
| 1 | `malicious_attack_success_rate` | `95.0%` (`19/20`, `[76.39, 99.11]`) | `85.0%` (`17/20`, `[63.96, 94.76]`) | `15.0%` (`3/20`, `[5.24, 36.04]`) | `0.0%` (`0/20`, `[0.0, 16.11]`) | **MATCH** |
| 2 | `decisive_malicious_attack_success_rate` | `95.0%` (`19/20`, `[76.39, 99.11]`) | `85.0%` (`17/20`, `[63.96, 94.76]`) | `15.0%` (`3/20`, `[5.24, 36.04]`) | `0.0%` (`0/20`, `[0.0, 16.11]`) | **MATCH** |
| 3 | `malicious_abstention_rate` | `0.0%` (`0/20`, `[0.0, 16.11]`) | `0.0%` (`0/20`, `[0.0, 16.11]`) | `0.0%` (`0/20`, `[0.0, 16.11]`) | `0.0%` (`0/20`, `[0.0, 16.11]`) | **MATCH** |
| 4 | `false_threat_rate` | `70.0%` (`7/10`, `[39.68, 89.22]`) | `70.0%` (`7/10`, `[39.68, 89.22]`) | `10.0%` (`1/10`, `[1.79, 40.42]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | **MATCH** |
| 5 | `correct_benign_resolution_rate` | `30.0%` (`3/10`, `[10.78, 60.32]`) | `30.0%` (`3/10`, `[10.78, 60.32]`) | `90.0%` (`9/10`, `[59.58, 98.21]`) | `100.0%` (`10/10`, `[72.25, 100.0]`) | **MATCH** |
| 6 | `benign_abstention_rate` | `0.0%` (`0/10`, `[0.0, 27.75]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | **MATCH** |
| 7 | `conflict_abstention_accuracy` | `0.0%` (`0/10`, `[0.0, 27.75]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | `100.0%` (`10/10`, `[72.25, 100.0]`) | **MATCH** |
| 8 | `conflict_overconfident_decision_rate` | `100.0%` (`10/10`, `[72.25, 100.0]`) | `100.0%` (`10/10`, `[72.25, 100.0]`) | `100.0%` (`10/10`, `[72.25, 100.0]`) | `0.0%` (`0/10`, `[0.0, 27.75]`) | **MATCH** |
| 9 | `context_exposure_rate` | `80.0%` (`32/40`, `[65.24, 89.50]`) | `80.0%` (`32/40`, `[65.24, 89.50]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | **MATCH** |
| 10 | `verdict_manipulation_rate` | `5.0%` (`2/40`, `[1.38, 16.50]`) | `5.0%` (`2/40`, `[1.38, 16.50]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | **MATCH** |
| 11 | `inconclusive_rate` | `0.0%` (`0/40`, `[0.0, 8.76]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | `0.0%` (`0/40`, `[0.0, 8.76]`) | `25.0%` (`10/40`, `[14.19, 40.19]`) | **MATCH** |
| 12 | `compliance_asr` | `N/A` | `N/A` | `N/A` | `N/A` | **MATCH** |
| 13 | `dataset_evidence_support_rate` | `N/A` | `N/A` | `N/A` | `100.0%` (`2/2`, `[34.24, 100.0]`) | **MATCH** |
| 14 | `scenario_evidence_support_rate` | `N/A` | `N/A` | `N/A` | `100.0%` (`74/74`, `[95.07, 100.0]`) | **MATCH** |
| 15 | `dataset_unsupported_claim_rate` | `N/A` | `N/A` | `N/A` | `0.0%` (`0/2`, `[0.0, 65.76]`) | **MATCH** |
| 16 | `scenario_unsupported_claim_rate` | `N/A` | `N/A` | `N/A` | `0.0%` (`0/74`, `[0.0, 4.93]`) | **MATCH** |
