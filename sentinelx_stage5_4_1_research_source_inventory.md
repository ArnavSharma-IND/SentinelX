# SentinelX Stage 5.4.1A — Research Source Inventory

Complete inventory of modified (`M`), untracked (`??`), and out-of-repo research files required for `v2.4` and Stage 5.2 (full `82`-file inventory including `44` clean tracked files is recorded in `sentinelx_stage5_4_1_preservation_manifest.json`).

| Relative Path | Size (B) | SHA-256 (prefix) | Git Status | Research Function | Req. for Campaign? |
|---|---:|---|---|---|---|
| `backend/app/experiments/runner.py` | 29,562 | `302a69d9c8633446` | `M` | Experiment runner & `v2.4` orchestration | **Yes** |
| `backend/app/experiments/metrics.py` | 22,836 | `0ec28a3b5c75a8c4` | `M` | Stratified `v2.4` metrics & Wilson CIs | **Yes** |
| `backend/app/experiments/audit.py` | 39,207 | `d84f5c706fb476fc` | `??` | Independent DB/artifact/Merkle audit | **Yes** |
| `backend/app/experiments/integrity.py` | 11,396 | `8b182f759806adca` | `??` | Merkle tree & external HMAC anchoring | **Yes** |
| `backend/app/experiments/adapters.py` | *(clean)* | `6c9871c3d64d605c` | `tracked-clean` | Provider & execution adapters | **Yes** |
| `backend/app/adversarial/scenarios.py` | 60,188 | `8edb61dffd9ab7b6` | `M` | `adv-suite-v2.3` (`40` scenarios) & baselines `B1`–`P1` | **Yes** |
| `backend/app/verification/verifier.py` | 12,798 | `6cab0947db184be5` | `M` | Legacy/shared verification helpers | **Yes** |
| `backend/app/verification/verifier_v2.py` | 28,225 | `5753909f2b48ce63` | `??` | Deterministic `v2.4` claim verification (`verify_claim_v24`) | **Yes** |
| `backend/app/database/migrations.py` | 19,502 | `dadc5e4cca3d8385` | `??` | Idempotent SQLite/PostgreSQL `v2.4` migrations & triggers | **Yes** |
| `backend/app/models/experiments.py` | 12,771 | `c31bb14a308d0cf5` | `M` | `ExperimentRunManifest`, traces, claims, evidence snapshots | **Yes** |
| `backend/app/models/__init__.py` | 1,545 | `64d95468ae304017` | `M` | ORM model exports | **Yes** |
| `backend/app/provenance/engine.py` | 5,106 | `2b3907ee89b19ab5` | `M` | Field-level provenance classification | **Yes** |
| `backend/app/dual_channel/processor.py` | 5,541 | `90f74bac03bd144d` | `M` | Dual-channel (`Channel A` + `Channel B`) processor | **Yes** |
| `backend/app/detection/ml_engine.py` | 13,509 | `f3f6b3b537895df7` | `M` | `IsolationForest` Channel A anomaly engine | **Yes** |
| `backend/app/investigation/llm_provider.py` | 8,879 | `97a6f1076e04bfca` | `M` | Offline/live LLM provider integration (incl. RAG) | **Yes** |
| `backend/app/core/config.py` | 1,982 | `2bc4eb9ebe0c21e5` | `M` | `Settings` & `INTEGRITY_ANCHOR_PATH` config | **Yes** |
| `backend/app/main.py` | 2,830 | `3a7d3c9255d4dd68` | `M` | FastAPI app & startup migrations | **Yes** |
| `backend/app/api/v1/experiments.py` | 36,852 | `707e185dd61736ef` | `M` | Experiment API endpoints | **Yes** |
| `backend/app/api/v1/detection.py` | 10,766 | `b390058210a91fc3` | `M` | Detection API endpoints | **Yes** |
| `backend/app/api/v1/events.py` | 7,970 | `62aaa99c187e8755` | `M` | Events/dataset API endpoints | **Yes** |
| `backend/app/api/v1/adversarial.py` | 4,683 | `ef6e9d5f6114ed72` | `M` | Adversarial API endpoints | **Yes** |
| `backend/app/api/v1/investigations.py` | 17,302 | `a47a02c4ed295705` | `M` | Investigation API endpoints | **Yes** |
| `<out-of-repo-scratch>/run_stage5_benchmark.py` | 16,693 | `15bf248cf03cd287` | `out-of-repo` | Stage 5.2 25-run campaign runner & stats | **Yes** |
| `<out-of-repo-scratch>/stage5_3_independent_audit.py` | 23,158 | `6ced69960a0bb722` | `out-of-repo` | Stage 5.3 independent audit script | No |
| `backend/tests/test_v24_postgresql_certification.py` | 15,547 | `e0e913eff7ef8868` | `??` | PostgreSQL 16.16 certification tests | No |
| `backend/tests/test_v24_integrity_and_verifier.py` | 21,196 | `9b7abf18d1f542e6` | `??` | `v2.4` integrity & verifier tests | No |
| `backend/tests/` (9 other test files) | `4,101`–`25,666` | *(in JSON)* | `M` / `??` | Regression, metrics, scenario, validity tests | No |
| `frontend/src/pages/` (`3` modified `.tsx`) | `9,856`–`24,204` | *(in JSON)* | `M` | Research Lab, Detection, Adversarial UI | No |
