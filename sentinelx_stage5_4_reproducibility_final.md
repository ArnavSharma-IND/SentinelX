# SentinelX Stage 5.4 — Reproducibility Assessment (Final Report)

**Date:** 2026-12-05  
**Final Verdict:** **REPRODUCIBLE WITH LIMITATIONS**

> **Important Distinction:** Stage 5.4 is a strictly read-only assessment of procedural, structural, and artifact reproducibility. No benchmark rerun was executed; therefore, **independent numerical reproduction from a clean environment is not claimed** beyond the Stage 5.3 read-only mathematical recomputation from persisted records.

---

## 1. Reproducibility Classification Matrix (All 9 Categories)

| # | Category | Classification | Summary of Evidence & Limitations |
|---:|---|---|---|
| 1 | **Source code** | **Partially reproducible** | Exact SHA-256 hashes of all 8 core backend files are documented, but `git_commit = f9ad9fa` predates `v2.2`–`v2.4`; `22` tracked files are modified (`M`) and `15+` core files (`audit.py`, `integrity.py`, `verifier_v2.py`, `migrations.py`, tests) are untracked (`??`), and `run_stage5_benchmark.py` is outside the repo. |
| 2 | **Environment** | **Reproducible with documented limitations** | OS, Python `3.13.3`, SQLite `3.49.1`, PostgreSQL `16.16` target, env var names, and `offline_deterministic_proxy` are documented, but `backend/requirements.txt` has stale pins vs `backend\.venv`, omits `scipy`, and lacks a lockfile. |
| 3 | **Dataset** | **Fully reproducible** | `SentinelX Synthetic Security Test` (`164fcc96-1d19-4d31-9474-1b88b7fed2a5`, `v1`, `6` unlabeled events) is preserved on disk (`sentinelx_sample.jsonl`) and in DB with exact SHA-256 `691658537cd6e587d5572cc76016d158cbd4f2819e4fab7ee140ed6677002a77`. |
| 4 | **Scenario suite** | **Reproducible with documented limitations** | `adv-suite-v2.3` (`40` scenarios: `20/10/10`) is deterministically defined in `scenarios.py`, but depends on preserving the uncommitted working-tree `scenarios.py` (DB table holds only `14` legacy scenarios). |
| 5 | **Experiment configuration** | **Fully reproducible** | All `25` `experiment_run_manifests` and `experiment_configurations` contain complete seeds, `40` `scenario_ids`, `train_split_ratio = 0.7`, `offline_deterministic_proxy`, `v2.4` schema, and `baseline_config`. |
| 6 | **Metric computation** | **Fully reproducible** | `metrics.py` + `audit.py` are deterministic; Stage 5.3 recomputed all `400` metric checks with `0` discrepancies. |
| 7 | **Statistical analysis** | **Fully reproducible** | Stage 5.3 reproduced all `12` McNemar/binomial `p_raw` and Holm–Bonferroni `p_holm` values to 6 decimal places, `SD = 0.0`, and `2,000`-rep cluster bootstrap CIs. |
| 8 | **Evidence & integrity verification** | **Fully reproducible** | `25/25` runs verified via `audit_experiment_run`, disk SHA-256, and `verify_external_anchor` (`59`-entry `data\integrity_anchors.jsonl` chain); requires `SENTINELX_INTEGRITY_HMAC_KEY` at runtime. |
| 9 | **Complete campaign reconstruction** | **Reproducible with documented limitations** | All inputs, configs, and preserved artifacts are intact, but clean reconstruction from Git + `requirements.txt` alone is blocked until working-tree changes, `run_stage5_benchmark.py`, and a dependency lockfile are committed. |

---

## 2. Missing Information, Limitations & Unresolved Dependencies

1. **Uncommitted Source Code (`f9ad9fa` Dirty Tree):** All `v2.2`–`v2.4` modifications and new modules must be committed (or archived with their exact SHA-256 digests) before a clean `git clone` can reproduce Stage 5.2.
2. **Out-of-Repo Orchestration Script:** `run_stage5_benchmark.py` currently lives in the Antigravity scratch directory rather than the repository.
3. **Dependency Lockfile Gap:** `backend/requirements.txt` does not match `backend\.venv` (`scipy==1.18.1` omitted; core packages drifted to newer versions) and no lockfile exists.
4. **No Automated Backup/Restore Script:** Backup and restoration procedures are documented in [sentinelx_stage5_4_artifact_preservation_audit.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_artifact_preservation_audit.md) but not automated in code.
5. **External Secret Dependency:** Re-verifying `data\integrity_anchors.jsonl` HMAC signatures requires `SENTINELX_INTEGRITY_HMAC_KEY` (kept out-of-repo).

---

## 3. Deliverables Index

1. [sentinelx_stage5_4_source_reproducibility.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_source_reproducibility.md)
2. [sentinelx_stage5_4_environment_reproducibility.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_environment_reproducibility.md)
3. [sentinelx_stage5_4_dataset_reproducibility.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_dataset_reproducibility.md)
4. [sentinelx_stage5_4_experiment_reproducibility.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_experiment_reproducibility.md)
5. [sentinelx_stage5_4_artifact_preservation_audit.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_artifact_preservation_audit.md)
6. [sentinelx_stage5_4_reproducibility_final.md](file:///c:/Users/Arnav%20Sharma/Desktop/SentinelX/sentinelx_stage5_4_reproducibility_final.md)
