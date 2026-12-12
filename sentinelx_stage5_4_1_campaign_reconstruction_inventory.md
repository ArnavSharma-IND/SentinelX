# SentinelX Stage 5.4.1A — Stage 5.2 Campaign Reconstruction Inventory

Verification of all `11` required components to reconstruct the `25`-run Stage 5.2 benchmark campaign (`B1`–`P1` × `5` seeds × `40` scenarios):

| # | Reconstruction Requirement | Preserved Artifact / Location | Status | Notes / Gaps |
|---:|---|---|---|---|
| 1 | Benchmark runner | `<out-of-repo-scratch>/run_stage5_benchmark.py` (`16,693` B, SHA-256 `15bf248cf03cd287...`) | **Preserved out-of-repo** | Must be reviewed & moved into repo (`scripts/` or `backend/scripts/`). |
| 2 | Baseline definitions (`B1`–`P1`) | `backend/app/adversarial/scenarios.py` (`M`) + `runner.py` (`M`) | **Preserved in working tree** | Uncommitted relative to `f9ad9fa`. |
| 3 | Scenario suite (`adv-suite-v2.3`) | `BUILTIN_SCENARIOS_V23` in `backend/app/adversarial/scenarios.py` (`40` scenarios: `20/10/10`) | **Preserved in working tree** | Uncommitted relative to `f9ad9fa`. |
| 4 | Random seed configuration | `sentinelx_stage5_execution_matrix.csv` + `experiment_run_manifests` (`42, 101, 202, 303, 404`) | **Preserved** | Complete. |
| 5 | Dataset input | `data\uploads\164fcc96-1d19-4d31-9474-1b88b7fed2a5\sentinelx_sample.jsonl` (`1,237` B) | **Preserved** | Exact SHA-256 `69165853...77002a77`. |
| 6 | Metric implementation (`v2.4`) | `backend/app/experiments/metrics.py` (`M`) + `audit.py` (`??`) | **Preserved in working tree** | Uncommitted relative to `f9ad9fa`. |
| 7 | Statistical analysis | `run_stage5_benchmark.py` (`2,000`-rep cluster bootstrap + Holm–Bonferroni) | **Preserved out-of-repo** | Requires `scipy==1.18.1` (missing from `requirements.txt`). |
| 8 | Experiment manifests (`25`) | `sentinelx_local.db` (`experiment_run_manifests`) | **Preserved** | `25/25` complete. |
| 9 | Provider configuration | `offline_deterministic_proxy`, `provider = offline`, `model_identifier = offline_deterministic_v1` | **Preserved** | Complete in manifests & `adapters.py`. |
| 10 | Evidence verification | `backend/app/verification/verifier_v2.py` (`??`) + `integrity.py` (`??`) | **Preserved in working tree** | Requires `SENTINELX_INTEGRITY_HMAC_KEY` at runtime for HMAC anchoring. |
| 11 | Artifact generation | `backend/app/experiments/runner.py` (`M`) + `data/artifacts/` (`25` JSON artifacts) | **Preserved** | Complete. |
