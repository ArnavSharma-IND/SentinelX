# SentinelX Architecture

## 1. Backend Architecture (`backend/app/`)
- **Entry Point (`app/main.py`):** Initializes FastAPI, CORS middleware, and `/api/v1` routers.
- **API Layer (`app/api/v1/`):** `auth`, `overview`, `datasets`, `ingestion`, `events`, `provenance`, `detection`, `correlation`, `investigations`, `adversarial`, `experiments`, and `health`.
- **Core Engines:**
  - `ingestion/parsers.py`: Parses CSV, JSON, JSONL, Syslog, Apache/Nginx, and plaintext logs into `SecurityEvent` rows while preserving raw payloads.
  - `provenance/engine.py` & `dual_channel/processor.py`: Classifies fields into trusted Channel A telemetry vs. untrusted Channel B text and scores injection contamination.
  - `detection/ml_engine.py`, `unsw_adapter.py`, `unsw_adapter_v13.py`: Trains and executes anomaly/classification models (`RandomForestClassifier`, `IsolationForest`, `OneClassSVM`, `Nystroem_SGDOneClassSVM`) on Channel A features only.
  - `correlation/graph_engine.py`: Builds shared-IP and temporal correlation edges (explicitly labeled as non-causal indicators).
  - `investigation/rag.py` & `llm_provider.py`: Provenance-constrained retrieval (`ProvenanceConstrainedRAG` with FAISS) and explicit provider abstraction (`offline`, `gemini`, `openai_compatible`).
  - `verification/verifier.py` & `verifier_v2.py`: Deterministic claim extraction, assertion checking, and conflict abstention.
  - `experiments/runner.py`, `metrics.py`, `audit.py`, `integrity.py`: Executes `B1–B4` and `P1` evaluations, computes `v2.4` metrics, builds Merkle trees, signs external anchors, and performs version-aware (`v2.4`/`v2.5`) independent audits.

## 2. Frontend Architecture (`frontend/src/`)
- **Entry & Routing (`App.tsx`):** Protected routes wrapped in `DashboardLayout` with `AuthProvider` and `QueryClientProvider`.
- **API Client (`services/api.ts`):** Typed `apiFetch` targeting `/api/v1` with cookie credentials and `ApiError` propagation.
- **Pages (`pages/`):** Overview, Ingestion, Log Explorer, Provenance & Dual Channel, Threat Detection & Correlation, Adversarial & Investigation, Evidence Explorer, Research Lab, Experiment Manager, Model Registry, Audit Logs, and Settings.
