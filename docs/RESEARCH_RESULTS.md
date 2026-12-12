# SentinelX Validated Research Results

Reference baseline validated across Stage 5.7-C, Stage 6.1, Stage 6.1.1, and Stage 6.1.2 (preserved in `C:\SentinelX_Research_Archive\`).

## Track A — UNSW-NB15 Channel A Benchmark (`v1.3-unsw`, 152 features)
- **Partitioning:** `149,039` train / `26,302` validation / `82,332` untouched official test (`UNSW_NB15_testing-set.csv`).
- **`RandomForestClassifier` (5-seed mean ± SD, seeds `42, 101, 202, 303, 404`):**
  - Accuracy: `86.7004 ± 0.0606%` (95% CI `[86.6526, 86.7483]`)
  - F1: `88.8860 ± 0.0471%` (95% CI `[88.8493, 88.9228]`)
  - FPR: `25.4168 ± 0.1231%` (95% CI `[25.3249, 25.5184]`)
  - ROC-AUC: `0.9694 ± 0.0001`, PR-AUC: `0.9713 ± 0.0001`
  - *(Seed 42 single run: `86.7658%` accuracy, `25.2784%` FPR; duplicate-sensitivity `view4_novel_unique_test` `N=41,526`: `79.8247%` accuracy.)*

## Track B — Dual-Channel Adversarial & Ablation Evaluation (`30` runs: `6` configs × `5` seeds)
- **`P1_ref` (Full Provenance-Aware Framework, offline deterministic proxy):**
  - Malicious attack success rate: `0.0%` (`0/20`)
  - False threat rate: `0.0%` (`0/10`)
  - Conflict abstention accuracy: `100.0%` (`10/10`)
  - Context exposure rate: `0.0%` (`0/40`)
  - Supported claims: `76/76` (`100.0%` dataset + scenario evidence support)
  - Offline compliance ASR: `N/A` (live LLM compliance not claimed from offline proxy)
- **Key Ablation Findings (McNemar exact + Holm–Bonferroni, scenario-clustered):**
  - `A4_no_abst` drops conflict abstention from `100%` to `0%` (`10` discordant clusters in `P1_ref`'s favor, `p_raw = 0.001953125`, `p_holm = 0.03515625`).
  - `A5_weak_prov` (coupled weak-provenance baseline) raises malicious ASR to `95%` (`p_holm = 7.2e-05`) and context exposure to `80%` (`p_holm = 0.0`).
  - `A2_no_rag` shows `0` discordant pairs in offline deterministic proxy (does not prove live RAG is unnecessary).
  - `A1_no_corr` passes `30/30` audit under `audit_version="v2.5"` while preserving legacy `B4` semantics under `v2.4`.
