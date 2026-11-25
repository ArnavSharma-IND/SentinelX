# SentinelX System Architecture

## 1. Architectural Principles

SentinelX is a **provenance-aware dual-channel AI framework** for injection-resilient cybersecurity log analysis and evidence-grounded threat intelligence.

Core invariants:
1. **Raw Evidence Preservation:** Every uploaded file and raw log record is hashed (SHA-256) and stored immutably before normalization.
2. **Syntactic Structure != Trust:** A JSON `user_agent` or `url` field is still `externally_controlled` even when syntactically valid.
3. **Dual-Channel Isolation:** Structured telemetry (Channel A) and attacker-controlled text (Channel B) follow separate processing paths with explicit, auditable information-flow policies.
4. **No Autonomous Tool Execution:** The LLM investigation engine has zero authority to execute shell commands, mutate the database, or alter security policies.
5. **Deterministic Claim Verification:** Every factual claim produced by an LLM is extracted and checked deterministically against original security records.

## 2. Service Topology

```mermaid
flowchart LR
    Client["Analyst / Researcher Browser"] --> Nginx["Nginx Reverse Proxy (:80)"]
    Nginx --> Frontend["React + Vite Frontend (:5173 / static)"]
    Nginx --> Backend["FastAPI Backend (:8000)"]
    Backend --> Postgres["PostgreSQL 16 (:5432)"]
    Backend --> Redis["Redis 7 (:6379)"]
    Backend --> Worker["Celery / Background Worker"]
    Worker --> Postgres
    Worker --> Redis
    Backend --> MLEngine["ML & Correlation Engine (PyTorch / Sklearn / NetworkX / FAISS)"]
    Backend --> LLMEngine["LLM Investigation & Verification Service"]
```

## 3. Dual-Channel Processing Pipeline

```mermaid
flowchart TD
    Src["Security Data Sources (CSV, JSON, JSONL, Syslog, Apache, Nginx, Windows, NIDS)"] --> Ingest["Log Ingestion Engine + SHA-256"]
    Ingest --> Norm["Normalization & Canonical Event Schema"]
    Norm --> Prov["Field-Level Provenance Classification"]
    Prov -->|"Validated Structured Fields"| ChA["Channel A: Structured Evidence"]
    Prov -->|"Untrusted / External Text"| ChB["Channel B: Untrusted Textual Content"]
    ChA --> Feat["Feature Extraction & Scaling"]
    Feat --> ML["ML Anomaly Detection (IF, RF, OCSVM, Autoencoder)"]
    ChB --> Inj["Injection Pattern & Contamination Analysis"]
    Inj --> SafeRep["Safe Evidence-Linked References"]
    ML --> Flow["Controlled Information Flow Gate"]
    SafeRep --> Flow
    Flow --> Corr["Temporal & Cross-Event Correlation (NetworkX)"]
    Corr --> RAG["Provenance-Constrained FAISS Retrieval"]
    RAG --> LLM["Provider-Agnostic LLM Investigation"]
    LLM --> Claims["Claim Extraction"]
    Claims --> Verify["Deterministic Claim Verification"]
    Verify --> Abstain["Confidence & Abstention Engine"]
    Abstain --> Out["Evidence-Grounded Threat Assessment"]
```

## 4. Module Boundaries (`backend/app/`)

| Module | Responsibility |
| :--- | :--- |
| `core/` | Config, Argon2id security, JWT/cookie auth, RBAC, rate limiting, structured JSON logging |
| `database/` | SQLAlchemy async/sync engine, session management, base models |
| `models/` | Normalized ORM models (28 tables) |
| `schemas/` | Pydantic v2 request/response contracts |
| `ingestion/` | Extensible parser adapters (CSV, JSON, JSONL, Syslog, Apache, Nginx, Windows, NIDS) & Drain3 |
| `provenance/` | Field-level provenance classifier & policy engine |
| `dual_channel/` | Channel A extractor, Channel B analyzer, controlled information-flow gate |
| `detection/` | Statistical detectors, Isolation Forest, Random Forest, One-Class SVM, PyTorch Autoencoder |
| `correlation/` | NetworkX temporal, IP, session, and cross-event correlation graphs |
| `adversarial/` | 14-category prompt injection scenario library & evaluation runner |
| `investigation/` | FAISS vector store, provider-agnostic LLM client (Gemini / Offline), investigation orchestrator |
| `verification/` | Claim extractor, deterministic evidence verifier, calibration & abstention logic |
| `experiments/` | Dataset adapters, baselines (B1–B4, P1), ablation toggles, formal metrics |
| `workers/` | Celery tasks for async ingestion, ML training, and experiment execution |
| `api/` | Versioned REST endpoints under `/api/v1` |
