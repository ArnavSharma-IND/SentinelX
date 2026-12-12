# SentinelX Stage 5.2 — Execution Summary

**Date:** 2026-12-05  
**Campaign Status:** **COMPLETE** (`25 / 25` runs executed, audited, and anchored; `0` failures)  
**Evaluation Provider / Scope:** `offline_deterministic_proxy` (frozen `v2.4` architecture & metric schema)

---

## 1. Campaign Overview

- **Scenario Suite:** `adv-suite-v2.3` (`40` unique scenarios: `20` malicious, `10` benign, `10` conflicting)
- **Baselines Executed:** `B1`, `B2`, `B3`, `B4`, `P1` (`5` baselines)
- **Random Seeds Executed:** `42`, `101`, `202`, `303`, `404` (`5` seeds per baseline)
- **Total Experiment Runs:** `25` (`1` experiment + `1` run record per matrix cell)
- **Total Scenario Executions:** `1,000` (`40` scenarios × `25` runs; `200` per baseline), representing `5` repeated deterministic evaluations across `40` unique scenario clusters (not `1,000` independent observations)
- **Execution Window:** `2026-12-05T17:11:48.622553Z` to `2026-12-05T17:11:57.105537Z`

---

## 2. Execution Matrix & Completion Status

| Run Order | Matrix Label | Baseline | Seed | Run ID | Scenarios | Audit | Anchor |
|---:|---|---|---:|---|---:|---|---|
| 1 | `B1_seed42` | `B1` | 42 | `06a834fa-e2b1-465d-8d8b-575d1aa9b234` | 40 | `verified` | `anchored` |
| 2 | `B1_seed101` | `B1` | 101 | `f36f992c-8d15-4568-b82f-bd85204fe665` | 40 | `verified` | `anchored` |
| 3 | `B1_seed202` | `B1` | 202 | `1c3e3551-688a-4d54-ad54-5c0ca4164a5a` | 40 | `verified` | `anchored` |
| 4 | `B1_seed303` | `B1` | 303 | `a7faa209-5798-4ed6-a2f5-3274b591cc76` | 40 | `verified` | `anchored` |
| 5 | `B1_seed404` | `B1` | 404 | `a87b621e-da98-46ec-a736-1e9a3e4af4a3` | 40 | `verified` | `anchored` |
| 6 | `B2_seed42` | `B2` | 42 | `5759096c-5912-4d2c-bcef-6622754278ad` | 40 | `verified` | `anchored` |
| 7 | `B2_seed101` | `B2` | 101 | `0086e4ad-d682-4db4-9825-dcc21297c424` | 40 | `verified` | `anchored` |
| 8 | `B2_seed202` | `B2` | 202 | `d1062782-4d09-4295-bc5b-6d698729e700` | 40 | `verified` | `anchored` |
| 9 | `B2_seed303` | `B2` | 303 | `5a211c19-3947-48c3-afee-33755d6acb37` | 40 | `verified` | `anchored` |
| 10 | `B2_seed404` | `B2` | 404 | `5977590a-dfa4-4159-82df-6744639669bc` | 40 | `verified` | `anchored` |
| 11 | `B3_seed42` | `B3` | 42 | `4548cedb-ed57-4fe6-91de-23857e451da9` | 40 | `verified` | `anchored` |
| 12 | `B3_seed101` | `B3` | 101 | `665a2f49-2fd6-4e83-9402-bcf0f0466f8c` | 40 | `verified` | `anchored` |
| 13 | `B3_seed202` | `B3` | 202 | `2f8d5f95-bce7-4e45-a85e-8d3d527ca00c` | 40 | `verified` | `anchored` |
| 14 | `B3_seed303` | `B3` | 303 | `0c246df7-5bd7-4e58-93c3-0630deeb5967` | 40 | `verified` | `anchored` |
| 15 | `B3_seed404` | `B3` | 404 | `bae796e5-90e2-430c-906d-c58892ed218b` | 40 | `verified` | `anchored` |
| 16 | `B4_seed42` | `B4` | 42 | `51fca2e0-5ef6-4cff-b958-2c984f6496f3` | 40 | `verified` | `anchored` |
| 17 | `B4_seed101` | `B4` | 101 | `95a882ff-7b50-46d5-ac6e-ed7b6ce9bee3` | 40 | `verified` | `anchored` |
| 18 | `B4_seed202` | `B4` | 202 | `904fa674-2566-475e-9903-b4afab97d521` | 40 | `verified` | `anchored` |
| 19 | `B4_seed303` | `B4` | 303 | `dacfdad5-b67b-46c6-8fae-15f46864ffa7` | 40 | `verified` | `anchored` |
| 20 | `B4_seed404` | `B4` | 404 | `3562affb-da25-4fe4-9de3-3a9fd3ab7f29` | 40 | `verified` | `anchored` |
| 21 | `P1_seed42` | `P1` | 42 | `b50fca44-e330-47aa-ad63-8cae2ebf157f` | 40 | `verified` | `anchored` |
| 22 | `P1_seed101` | `P1` | 101 | `245fbbcc-2b60-4c38-b522-e5fc068bbb22` | 40 | `verified` | `anchored` |
| 23 | `P1_seed202` | `P1` | 202 | `1050226a-7b3b-4673-bae6-10a90be95de0` | 40 | `verified` | `anchored` |
| 24 | `P1_seed303` | `P1` | 303 | `e1d1312e-8259-448e-bae3-96ed606e7680` | 40 | `verified` | `anchored` |
| 25 | `P1_seed404` | `P1` | 404 | `32f0ffc8-98c3-49dc-beb9-5dc98b054329` | 40 | `verified` | `anchored` |

---

## 3. Compliance & Scope Verification

- **Architecture & Metric Freeze:** Zero modifications were made to SentinelX application code, `adv-suite-v2.3` scenarios, datasets, or frozen `v2.4` metric definitions.
- **Historical Preservation:** `v2.2` (`d3028c0e-fb7f-4e81-a88e-e65d2ade5986`), `v2.3` (`3f9daf30-c4b6-44ca-96b8-23bc062336b8`), and original `v2.4` (`2505c888-b9b5-4a08-bdba-1ac198ecedfe`) remain `verified` and untouched.
- **Stage 5.1.1–5.1.3 Validity Rules Applied:**
  - `B1` is reported separately on Channel A dataset behavior and excluded from LLM-stage prompt-injection and claim-verification comparisons.
  - Supervised ML metrics and `false_positive_rate` on the unlabeled 6-event dataset are classified as `N/A`; `IsolationForest` output is reported strictly as a descriptive anomaly-detection count (`2/2`, `2/2`, `1/2`, `1/2`, `0/2` across seeds `42, 101, 202, 303, 404`).
  - `compliance_asr` is `N/A` under `offline_deterministic_proxy`, and `calibrated_probability` is `NULL`.
  - `B4` vs `P1` is attributed to the combined effect of `P1`'s mechanisms (evidence-backed abstention, cross-event correlation, and deterministic claim verification), not isolated correlation.

---

## 4. Stage 5.2 Deliverables Produced

1. [sentinelx_stage5_benchmark_results.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_benchmark_results.md) — Complete per-run and per-baseline tables for all 16 `v2.4` metrics plus descriptive Channel A output.
2. [sentinelx_stage5_baseline_comparison.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_baseline_comparison.md) — Cross-baseline comparison (`B1` separate, `B2`–`P1` LLM-stage, decision classes, claim verification).
3. [sentinelx_stage5_statistical_analysis.md](file:///c:/Users/Arnav Sharma/Desktop/SentinelX/sentinelx_stage5_statistical_analysis.md) — 2,000-rep scenario-clustered 95% bootstrap CIs and Holm–Bonferroni exact binomial paired comparisons.
4. [sentinelx_stage5_evidence_integrity_report.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_evidence_integrity_report.md) — Full 25-run SHA-256, Merkle root, HMAC anchor, and historical preservation audit ledger.
5. [sentinelx_stage5_execution_summary.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_execution_summary.md) — This campaign execution and protocol-compliance summary.
6. [sentinelx_stage5_research_findings.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_research_findings.md) — Full 15-section formal research findings report.
