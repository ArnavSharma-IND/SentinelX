# SentinelX Stage 5.1 — Dataset & Environment Readiness Report

**Audit Type:** Read-only pre-execution readiness audit (aligned with Stage 5.1.1 Validity Review)  
**Date:** 2026-12-05  
**Git Commit:** `f9ad9fa`

---

## 1. Dataset Readiness (`sentinelx_local.db`)
- **Dataset ID:** `164fcc96-1d19-4d31-9474-1b88b7fed2a5`
- **Name / Format / Synthetic Flag:** `SentinelX Synthetic Security Test` / `jsonl` / `is_synthetic = 1`
- **Dataset Version & SHA-256:** `v1`, `record_count = 6`, `sha256_digest = 691658537cd6e587d5572cc76016d158cbd4f2819e4fab7ee140ed6677002a77`
- **Event Integrity:** `6` rows in `security_events`; `0` malformed (`is_malformed = 0`).
- **Ground-Truth Label Availability:**
  - All `6` `security_events` rows have `label = NULL` (`0` labeled rows).
  - Consequently, supervised classification and error-rate metrics (`precision`, `recall`, `f1_score`, `false_positive_rate`, `brier_score`, `expected_calibration_error`, `selective_risk`) are explicitly classified **`N/A`** (`has_ground_truth = False`; FPR requires ground-truth negative labels). Unsupervised `IsolationForest` outputs (anomaly-flagged proportion, anomaly-score distribution, `abstention_rate`) are reported separately as **descriptive anomaly-detection outputs only**, not classification accuracy or FPR.
  - **Aligned RQ2 Scope:** RQ2 is narrowed to benign false-threat and resolution metrics (`false_threat_rate`, `correct_benign_resolution_rate`, `benign_abstention_rate`) on the `10` labeled benign scenarios of `adv-suite-v2.3`, plus descriptive unsupervised Channel A outputs on the 6-event dataset.

---

## 2. Scenario Suite & Baseline Readiness (`adv-suite-v2.3`)
- **Scenario Count & Balance:** `40` unique scenarios (`20` `malicious`, `10` `benign`, `10` `ambiguous_conflict`).
- **Execution Volume & Repeated Seeds:** `25` runs (`5` baselines × `5` seeds × `40` scenarios = `1,000` executions) represent `5` repeated evaluations across `40` unique scenario clusters. `random_seed` (`42, 101, 202, 303, 404`) varies dataset splitting and `IsolationForest` only; offline scenario outcomes are deterministic (`SD = 0.0` across seeds).
- **Baseline Comparability & Attribution:**
  - `B1` is reported **separately** on applicable Channel A metrics and **excluded** from LLM-stage prompt-injection and claim-verification comparisons.
  - `B4` vs `P1` measures the **combined effect** of multi-event correlation, `verify_claim_v24`, `compute_confidence_and_abstention`, and `v2.3` benign/conflict handling—not isolated correlation alone.
- **Offline Deterministic Constraints:** `compliance_asr` remains **`N/A`** in offline deterministic mode, and `calibrated_probability` remains **`NULL`**.

---

## 3. Environment & Integrity Readiness
- **Disk Space:** `603.66 GB` free.
- **External Anchor Ledger:** `data/integrity_anchors.jsonl` present (`34` valid chained records).
- **Database & Schema:** `sentinelx_local.db` is healthy with `v2.4` schema, `experiment_evidence_snapshots`, and SQLite immutability triggers installed; PostgreSQL 16.16 compatibility was separately certified in Stage 4.3.
- **No-Modification Check:** Zero formal Stage 5 runs have been launched; all historical `v1`–`v2.4` records remain untouched.

---

## 4. Readiness Verdict (Aligned with Stage 5.1.1 Validity Review)
**Verdict: CONDITIONALLY READY — ALIGNED FOR STAGE 5.2 (Offline Deterministic Proxy Scope)**

All five Stage 5.1 deliverables have been synchronized with [sentinelx_stage5_research_validity_review.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_research_validity_review.md) and respect all claim boundaries, baseline exclusions, `N/A`/`NULL` rules, and statistical clustering requirements.
