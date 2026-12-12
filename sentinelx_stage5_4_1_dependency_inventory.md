# SentinelX Stage 5.4.1A — Dependency Inventory

**Mode:** Read-only inspection (no packages installed; no `requirements.txt` or lockfiles modified)

---

## 1. Runtime & Toolchain Versions

| Component | Observed Version |
|---|---|
| Python (`backend\.venv`) | `3.13.3` (`Windows-11-10.0.26300-SP0 AMD64`) |
| Installed `.venv` Packages | `77` distributions (full list in `sentinelx_stage5_4_1_preservation_manifest.json`) |
| Backend Lockfile | **None** (`requirements.lock` / `uv.lock` / `poetry.lock` absent) |
| Node.js / npm | `v24.12.0` / `11.6.2` |
| Frontend Manifest / Lockfile | `frontend/package.json` (`713` B) + `frontend/package-lock.json` (`103,555` B) |

---

## 2. Backend `requirements.txt` vs Actual Tested `backend\.venv`

| Package | Declared in `backend/requirements.txt` | Actual `backend\.venv` | Status / Issue |
|---|---|---|---|
| `fastapi` | `==0.115.6` | `0.165.0` | **Stale pin** |
| `sqlalchemy` | `==2.0.36` | `2.1.9` | **Stale pin** |
| `pydantic` | `==2.10.4` | `2.14.4` | **Stale pin** |
| `alembic` | `==1.14.0` | `1.20.1` | **Stale pin** |
| `psycopg` | `psycopg[binary]==3.2.3` | `3.3.9` | **Stale pin** |
| `numpy` | `==2.2.1` | `2.5.5` | **Stale pin** (used by metrics & bootstrap) |
| `scikit-learn` | `==1.6.1` | `1.9.1` | **Stale pin** (used by `IsolationForest`) |
| `networkx` | `==3.4.2` | `3.7` | **Stale pin** (used by `graph_engine.py`) |
| `scipy` | *(missing)* | `1.18.1` | **Missing dependency** (required by `binomtest` in statistical analysis) |

---

## 3. Frontend Dependencies (`frontend/package.json`)

- **Runtime (`dependencies`):** `@tanstack/react-query` (`^5.62.7`), `lucide-react` (`^0.468.0`), `react` (`^18.3.1`), `react-dom` (`^18.3.1`), `react-hook-form` (`^7.54.2`), `react-router-dom` (`^7.1.1`), `recharts` (`^2.15.0`), `zod` (`^3.24.1`).
- **Dev (`devDependencies`):** `@tailwindcss/vite` (`^4.0.0`), `@types/react` (`^18.3.12`), `@types/react-dom` (`^18.3.5`), `@vitejs/plugin-react` (`^4.3.4`), `tailwindcss` (`^4.0.0`), `typescript` (`^5.7.2`), `vite` (`^6.0.5`).
- **Lockfile:** `frontend/package-lock.json` is present and clean (`tracked-clean`).
