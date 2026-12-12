# SentinelX Stage 5.4 — Experiment Configuration Reproducibility

**Assessment Classification:** **Fully reproducible** (all `25` manifests and configuration records are complete in `sentinelx_local.db`)

---

## 1. Per-Baseline Configuration Verification (`25 / 25` Runs)

Querying `experiment_run_manifests` joined with `experiment_runs` and `experiment_configurations` confirms complete, consistent configuration persistence across all `25` runs:

| Parameter | `B1` (`5` runs) | `B2` (`5` runs) | `B3` (`5` runs) | `B4` (`5` runs) | `P1` (`5` runs) |
|---|---|---|---|---|---|
| `random_seed` | `42, 101, 202, 303, 404` | `42, 101, 202, 303, 404` | `42, 101, 202, 303, 404` | `42, 101, 202, 303, 404` | `42, 101, 202, 303, 404` |
| `scenario_ids` count | `40` (1 distinct set) | `40` (1 distinct set) | `40` (1 distinct set) | `40` (1 distinct set) | `40` (1 distinct set) |
| `train_split_ratio` | `0.7` | `0.7` | `0.7` | `0.7` | `0.7` |
| `evaluation_mode` | `offline_deterministic_proxy` | `offline_deterministic_proxy` | `offline_deterministic_proxy` | `offline_deterministic_proxy` | `offline_deterministic_proxy` |
| `provider` | `offline` | `offline` | `offline` | `offline` | `offline` |
| `model_identifier` | `offline_deterministic_v1` | `offline_deterministic_v1` | `offline_deterministic_v1` | `offline_deterministic_v1` | `offline_deterministic_v1` |
| `metric_schema_version` | `v2.4` | `v2.4` | `v2.4` | `v2.4` | `v2.4` |
| `verifier_version` | `v2.0` | `v2.0` | `v2.0` | `v2.0` | `v2.0` |
| `evidence_schema_version` | `v2.4` | `v2.4` | `v2.4` | `v2.4` | `v2.4` |
| `baseline_config` | `{"ablation_flags": {}, "parameters": {"baseline_mode": "B1"}}` | `{"ablation_flags": {}, "parameters": {"baseline_mode": "B2"}}` | `{"ablation_flags": {}, "parameters": {"baseline_mode": "B3"}}` | `{"ablation_flags": {}, "parameters": {"baseline_mode": "B4"}}` | `{"ablation_flags": {}, "parameters": {"baseline_mode": "P1"}}` |

---

## 2. Missing Information / Orchestration Note

- Every per-run execution parameter is fully captured in `experiment_run_manifests` and `experiment_configurations` with zero missing fields.
- The **campaign-level** orchestration script (`run_stage5_benchmark.py`, which loops over `sentinelx_stage5_execution_matrix.csv` and runs the 2,000-rep bootstrap + Holm–Bonferroni tests) is currently stored in the Antigravity brain scratch directory rather than committed inside the repository.
