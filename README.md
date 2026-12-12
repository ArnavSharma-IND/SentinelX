# SentinelX

**SentinelX: A Provenance-Aware Dual-Channel AI Framework for Injection-Resilient Cybersecurity Log Analysis and Evidence-Grounded Threat Intelligence.**

## Overview
SentinelX separates structured statistical telemetry (**Channel A**) from untrusted free-text log payloads (**Channel B**) to prevent prompt-injection manipulation during AI-assisted threat investigations, while verifying every generated claim deterministically against immutable cryptographic evidence snapshots.

## Technology Stack
- **Backend:** Python 3.13, FastAPI, SQLAlchemy, Pydantic v2, scikit-learn, FAISS (`faiss-cpu`), SQLite / PostgreSQL.
- **Frontend:** React 18, TypeScript, Vite 6, TanStack React Query, React Router, Tailwind CSS.

## Quick Start

### 1. Backend
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "."
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
Health check: `GET http://127.0.0.1:8000/api/v1/health`  
API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend
```powershell
cd frontend
npm ci
npm run dev
```
Production build: `npm run build` (`tsc -b && vite build`)

### 3. Configuration
Copy `.env.example` to `.env` and configure:
- `LLM_PROVIDER`: `offline` (default deterministic mode), `gemini`, or `openai_compatible` (live modes require valid API keys and fail explicitly on misconfiguration or request failure).
- `SECRET_KEY` and `SENTINELX_INTEGRITY_HMAC_KEY`: must be overridden in non-development environments.

## Testing
```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\python.exe -m pytest backend\tests\ -v
```

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Database & Integrity](docs/DATABASE.md)
- [Security & Threat Model](docs/SECURITY.md)
- [Validated Research Results](docs/RESEARCH_RESULTS.md)
- [Demonstration Guide](docs/DEMO_GUIDE.md)
