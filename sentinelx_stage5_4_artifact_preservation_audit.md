# SentinelX Stage 5.4 — Artifact Preservation & Restoration Audit

**Assessment Classification:** **Fully reproducible** (with no automated backup/restore script currently in repo)

---

## 1. Reconstruction Sufficiency Check

| Target Reconstruction Scope | Preserved Primary Sources | Sufficient? |
|---|---|---|
| Experiment-level results & manifests | `sentinelx_local.db` (`experiments`, `experiment_runs`, `experiment_run_manifests`, `experiment_metrics`) + `25` JSON artifacts | **Yes** |
| Scenario-level traces (`1,000` rows) | `experiment_scenario_traces` + per-run JSON artifacts | **Yes** |
| Claim-level verification (`380` `P1` claims) | `experiment_claim_records` + per-run JSON artifacts | **Yes** |
| Evidence snapshots (`260` `P1` snapshots) | `experiment_evidence_snapshots` + per-run JSON artifacts | **Yes** |
| Metric calculations (`400` checks) | `backend/app/experiments/metrics.py` + `audit.py` + persisted traces/claims | **Yes** |
| Statistical comparisons | `sentinelx_stage5_statistical_analysis.md`, `sentinelx_stage5_baseline_comparison.md`, `stage5_campaign_results.json` | **Yes** |
| Integrity verification | `data\integrity_anchors.jsonl` (`59` entries) + `backend/app/experiments/integrity.py` + `SENTINELX_INTEGRITY_HMAC_KEY` | **Yes** |

---

## 2. Preservation Strategy & Documented Backup / Restoration Procedure

- **Preserved Assets:** `sentinelx_local.db` (`8,384,512` bytes), `data\integrity_anchors.jsonl` (`59` entries), `data\uploads\164fcc96-1d19-4d31-9474-1b88b7fed2a5\sentinelx_sample.jsonl`, `data\` JSON artifacts (`260` `.json`, `416` `.jsonl`, `17` `.joblib`), and working-tree source files.
- **Gap:** No automated backup/restore script exists in the repository (`*backup*` search returned zero backend scripts).
- **Documented Offline Backup & Restoration Procedure (not executed in Stage 5.4):**
  1. **Backup:** Stop all writers/servers, copy `sentinelx_local.db` (using SQLite `.backup` or cold file copy), `data\integrity_anchors.jsonl`, `data\uploads\`, `data\artifacts\`, and a `git diff` + archive of untracked working-tree files (`audit.py`, `integrity.py`, `verifier_v2.py`, `migrations.py`, tests) to immutable off-host storage. Store `SENTINELX_INTEGRITY_HMAC_KEY` separately in a secrets vault.
  2. **Restore:** Restore the source archive onto commit `f9ad9fa`, restore `sentinelx_local.db` and `data\`, set `SENTINELX_INTEGRITY_HMAC_KEY`, and run `audit_experiment_run` + `verify_external_anchor` on all `25` formal runs and `3` historical runs (`v2.2`, `v2.3`, `v2.4`) in read-only mode to confirm zero drift.
