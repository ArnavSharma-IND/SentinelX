# SentinelX Stage 5.4 — Source Code & Version Reproducibility

**Assessment Classification:** **Partially reproducible** (exact working-tree SHA-256 hashes are documented, but the recorded `git_commit` alone is insufficient)

---

## 1. Git Commit & Working-Tree Status

- **Recorded `git_commit` in all 25 Stage 5.2 manifests:** `f9ad9fa` (`f9ad9fa22dbdbc6a52b4d9496c590c3cd0ed06be` — *"Checkpoint: working SentinelX baseline before Threat Detection improvements"*).
- **Working-Tree Status:** **Dirty (`22` modified tracked files, `15+` untracked code/test files, plus `data/` and Stage 5 markdown deliverables).**
- **Sufficiency Finding:** A clean checkout of `f9ad9fa` is **NOT** sufficient to identify or reconstruct the exact `v2.4` code used in Stage 5.2. All `v2.2`–`v2.4` enhancements—including `runner.py`, `metrics.py`, `scenarios.py`, `models/experiments.py` (modified) and `audit.py`, `integrity.py`, `verifier_v2.py`, `migrations.py` (untracked)—reside in the uncommitted working tree. In addition, the Stage 5.2 campaign runner script (`run_stage5_benchmark.py`) resides in the Antigravity brain scratch directory outside the Git repository.

---

## 2. Version Identifiers & Core Source File SHA-256 Hashes

| Component | Recorded Version / Status |
|---|---|
| `software_version` | `0.1.0` |
| `metric_schema_version` | `v2.4` |
| `scenario_suite_version` | `adv-suite-v2.3` |
| `verifier_version` | `v2.0` |
| `evidence_schema_version` | `v2.4` |
| DB Migration Mechanism | Custom idempotent `backend/app/database/migrations.py` (`alembic_version` table not present in `sentinelx_local.db`) |

| Source File | Git Status | SHA-256 Hash |
|---|---|---|
| `backend/app/experiments/runner.py` | `M` (modified) | `302a69d9c863344672caf4d4132998b09e70769370775207a7a9dde1f76863c3` |
| `backend/app/experiments/metrics.py` | `M` (modified) | `0ec28a3b5c75a8c46f431330f41ae4ab3eb68c1ef04da329b6c4c9c9c7296f12` |
| `backend/app/experiments/audit.py` | `??` (untracked) | `d84f5c706fb476fc6c6048de5d3e6cedda752752c19166161eafcf3e61eaeb2a` |
| `backend/app/experiments/integrity.py` | `??` (untracked) | `8b182f759806adca4c8e21130adaa4df6428ecd98525fd2cfbb9f72b4e8bcbaa` |
| `backend/app/experiments/adapters.py` | Clean / tracked | `6c9871c3d64d605c4e021713b10aa2b4fbd58cc3721b77a08ecf5999cba310fa` |
| `backend/app/adversarial/scenarios.py` | `M` (modified) | `8edb61dffd9ab7b630498104bd76be42b7d85efc0f558377f73441e3e866110f` |
| `backend/app/verification/verifier_v2.py` | `??` (untracked) | `5753909f2b48ce63854f959d9cccb3bff0a14de0a12fe746afefed0ec6302a1f` |
| `backend/app/models/experiments.py` | `M` (modified) | `c31bb14a308d0cf544d0768d01d256595eb157885ff7c691a4d4c531bc1f4a34` |
