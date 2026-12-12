# SentinelX Stage 5.4 — Environment Reproducibility

**Assessment Classification:** **Reproducible with documented limitations**

---

## 1. Runtime & Platform Specifications

| Dimension | Observed Value |
|---|---|
| Operating System & Architecture | `Windows-11-10.0.26300-SP0 AMD64` |
| Python Version | `3.13.3` (`MSC v.1943 64 bit (AMD64)`) |
| SQLite Version | `3.49.1` |
| PostgreSQL Certification Target | PostgreSQL `16.16` (certified separately in Stage 4.3; Stage 5.2 ran on SQLite) |
| Execution Environment | `backend\.venv\Scripts\python.exe` |

---

## 2. Dependency Version Drift (`requirements.txt` vs `backend\.venv`)

No lockfile (`requirements.lock`, `uv.lock`, or `poetry.lock`) exists in the repository. `backend/requirements.txt` pins older versions than those installed in `backend\.venv` and omits `scipy`:

| Package | `backend/requirements.txt` | `backend\.venv` (Actual) |
|---|---|---|
| `fastapi` | `0.115.6` | `0.165.0` |
| `sqlalchemy` | `2.0.36` | `2.1.9` |
| `scikit-learn` | `1.6.1` | `1.9.1` |
| `numpy` | `2.2.1` | `2.5.5` |
| `scipy` | *(omitted)* | `1.18.1` |
| `pydantic` | `2.10.4` | `2.14.4` |
| `alembic` | `1.14.0` | `1.20.1` |
| `psycopg` | `psycopg[binary]==3.2.3` | `3.3.9` |
| `networkx` | `3.4.2` | `3.7` |

---

## 3. Configuration, Provider & Seed Parameters

- **Required `Settings` Environment Variables (names only; no secrets exposed):** `APP_NAME`, `APP_ENV`, `APP_VERSION`, `SECRET_KEY`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `REFRESH_TOKEN_EXPIRE_DAYS`, `ALLOWED_ORIGINS`, `DATABASE_URL`, `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`, `STORAGE_DIR`, `MODEL_DIR`, `FAISS_DIR`, `ARTIFACT_DIR`, `INTEGRITY_ANCHOR_PATH`, `SENTINELX_INTEGRITY_HMAC_KEY`, `MAX_UPLOAD_MB`, `LLM_PROVIDER`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_MODEL`.
- **Stage 5.2 Provider & Mode:** `evaluation_mode = "offline_deterministic_proxy"`, `provider = "offline"`, `model_identifier = "offline_deterministic_v1"` (requires no external LLM API keys).
- **Random Seeds:** `42`, `101`, `202`, `303`, `404` (control Channel A `IsolationForest` train/test split; Channel B scenario evaluation is deterministic).
