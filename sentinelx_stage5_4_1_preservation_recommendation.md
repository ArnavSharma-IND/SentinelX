# SentinelX Stage 5.4.1A — Preservation Recommendation & Readiness Classification

**Preservation Readiness Verdict:** **READY WITH MANUAL REVIEW**

*(All `82` source/config/test/UI/orchestration files and all data/DB/anchor assets are accounted for and hashed in `sentinelx_stage5_4_1_preservation_manifest.json`, but manual review is required to resolve the dirty Git tree, out-of-repo scripts, and `requirements.txt` drift before committing or archiving in Stage 5.4.1B.)*

---

## 1. Files to Preserve, Exclude, and Manually Review

- **Preserve in Source Repository / Archive (`80` in-repo files + `2` reviewed scratch scripts):**
  - All `backend/app/` modules (`M`, `??`, and `tracked-clean`), `backend/tests/` (`11` files), `frontend/src/` (`15` files), `frontend/package.json`, `frontend/package-lock.json`, `backend/requirements.txt`, `backend/alembic.ini`, `.env.example`, `.gitignore`, `README.md`, and Stage 5 `.md`/`.csv`/`.json` deliverables.
- **Exclude from General Source Archive (`9` categories):**
  - `.env` / runtime secrets (`SECRET_KEY`, `SENTINELX_INTEGRITY_HMAC_KEY`, DB/LLM credentials), `backend/.venv/`, `frontend/node_modules/`, `frontend/dist/`, `**/__pycache__/`, `.pytest_cache/`, `test_adv_reg.db`.
  - Operational data/DB/ledger (`sentinelx_local.db`, `data/integrity_anchors.jsonl`, `data/artifacts/`, `data/uploads/`, `data/models/`, `data/faiss/`) should be excluded from the *source* archive and preserved in a **separate immutable research-data & integrity backup**.
- **Require Manual Review Before Stage 5.4.1B:**
  1. Staging & committing `22` modified + `14` untracked source/test files currently sitting on top of `f9ad9fa`.
  2. Moving `run_stage5_benchmark.py` (and optionally `stage5_3_independent_audit.py`) from Antigravity scratch into a versioned repo directory (e.g., `backend/scripts/`).
  3. Updating `backend/requirements.txt` (adding `scipy==1.18.1` and aligning pins) and generating a frozen lockfile from `backend\.venv`.
  4. Reviewing `frontend/tsconfig.tsbuildinfo` (`M`) — typically excluded or regenerated rather than committed as source.

---

## 2. Proposed Archive Structure & Backup Destinations

1. **Source Archive (`sentinelx-v2.4-source`):** Clean Git commit/tag + `requirements.lock` + `backend/scripts/run_stage5_benchmark.py` + Stage 5 documentation.
2. **Research Data & Integrity Backup (`sentinelx-stage5-data`):** Cold copy of `sentinelx_local.db`, `data/integrity_anchors.jsonl`, `data/uploads/`, `data/artifacts/`, `data/models/`, `data/faiss/`.
3. **Secrets Vault (Separate):** `SENTINELX_INTEGRITY_HMAC_KEY` and any DB/API credentials (never co-located with the source archive).
4. **Proposed Destinations:** Primary local offline immutable archive + secondary encrypted off-host/cloud backup.

---

## 3. Proposed Post-Preservation Integrity Verification Procedure

1. Verify every restored source file against the SHA-256 digests in `sentinelx_stage5_4_1_preservation_manifest.json`.
2. Verify `sentinelx_sample.jsonl` SHA-256 (`691658537cd6e587d5572cc76016d158cbd4f2819e4fab7ee140ed6677002a77`).
3. Run `audit_experiment_run` and `verify_external_anchor` (read-only) on all `25` Stage 5.2 runs and `3` historical runs (`v2.2`, `v2.3`, `v2.4`).

---

## 4. Risks & Unresolved Issues

- **Dirty Git State Risk:** Until committed, `git_commit = f9ad9fa` in manifests does not match working-tree source.
- **Dependency Drift Risk:** `backend/requirements.txt` does not match `backend\.venv` (`scipy` missing; 8 core pins stale).
- **Single-Copy DB/Anchor Risk:** No automated backup script currently exists in the repository.
