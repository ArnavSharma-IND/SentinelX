# SentinelX Stage 5.4.1A — Exclusion and Sensitive-File Review

**Policy:** No secret values, API keys, passwords, JWT secrets, or HMAC keys are read or exposed.

---

## 1. Sensitive & Excluded Items (`9` Categories)

| Item / Path | Classification | Sensitivity | Recommendation | Rationale |
|---|---|---|---|---|
| `.env` (if present at runtime) & runtime env vars | Credentials & secrets | **SENSITIVE** | **EXCLUDE** | Holds `SECRET_KEY`, `SENTINELX_INTEGRITY_HMAC_KEY`, DB credentials, `GEMINI_API_KEY`, `OPENAI_COMPATIBLE_API_KEY`. Currently no `.env` file exists on disk in repo/backend/frontend (only `.env.example` template). |
| `sentinelx_local.db` (`8,384,512` B) | Primary research DB | **SENSITIVE (Operational)** | **EXCLUDE from source archive; preserve in dedicated DB backup** | Contains persisted users/roles alongside all `25` Stage 5.2 runs, `1,000` traces, `380` claims, `260` snapshots, and `3` historical runs. |
| `data/integrity_anchors.jsonl` (`59` entries) | External anchor ledger | Non-secret HMAC tags | **EXCLUDE from source archive; preserve in dedicated ledger backup** | External HMAC-chained trust ledger; must remain separate from source code. |
| `data/artifacts/`, `data/uploads/`, `data/models/`, `data/faiss/` | Preserved data & artifacts | Non-secret | **EXCLUDE from source archive; preserve in dedicated data backup** | Contains `260` `.json`, `416` `.jsonl`, `17` `.joblib`, and `sentinelx_sample.jsonl` (`1,237` B). |
| `backend/.venv/` | Virtual environment | Non-secret | **EXCLUDE** | Platform-specific Python virtualenv; rebuild from lockfile. |
| `frontend/node_modules/` | Node dependencies | Non-secret | **EXCLUDE** | Rebuild from `frontend/package-lock.json`. |
| `frontend/dist/` | Build output | Non-secret | **EXCLUDE** | Rebuild via `npm run build`. |
| `**/__pycache__/`, `.pytest_cache/` | Ephemeral caches | Non-secret | **EXCLUDE** | Regenerated automatically. |
| `test_adv_reg.db` | Test SQLite DB | Non-secret | **EXCLUDE** | Ephemeral regression test database artifact. |

---

## 2. Sensitive Runtime Dependency Note

- **`SENTINELX_INTEGRITY_HMAC_KEY`:** Stage 5.2 anchor creation and Stage 5.3 anchor verification depend on this out-of-repo HMAC secret. Offline benchmark execution (`offline_deterministic_proxy`) does **not** require `GEMINI_API_KEY` or `OPENAI_COMPATIBLE_API_KEY`.
