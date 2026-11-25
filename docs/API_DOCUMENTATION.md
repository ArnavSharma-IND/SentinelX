# API Documentation (`/api/v1`)

Interactive OpenAPI/Swagger documentation is served at `/docs` and `/openapi.json`.

- **Health:** `GET /api/v1/health`
- **Auth:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `GET /api/v1/auth/audit-logs`
- **Overview:** `GET /api/v1/overview/stats`
- **Datasets:** `GET /api/v1/datasets/adapters`, `POST /api/v1/datasets/upload`, `GET /api/v1/datasets`, `GET /api/v1/datasets/{id}`, `DELETE /api/v1/datasets/{id}`
- **Ingestion:** `POST /api/v1/ingestion/start`, `GET /api/v1/ingestion`, `GET /api/v1/ingestion/{job_id}`, `GET /api/v1/ingestion/{job_id}/errors`
- **Events & Dual-Channel:** `GET /api/v1/events`, `GET /api/v1/events/{id}`, `GET /api/v1/events/{id}/dual-channel`
- **Provenance:** `GET /api/v1/provenance/policies`, `POST /api/v1/provenance/classify`, `GET /api/v1/provenance/{event_id}`
- **Detection:** `POST /api/v1/detection/train`, `POST /api/v1/detection/run`, `GET /api/v1/detection/results`, `GET /api/v1/detection/models`
- **Correlation:** `POST /api/v1/correlation/run`, `GET /api/v1/correlation`, `GET /api/v1/correlation/{graph_id}`
- **Adversarial:** `GET /api/v1/attacks/scenarios`, `POST /api/v1/attacks/run`, `GET /api/v1/attacks/results`
- **Investigations:** `POST /api/v1/investigations`, `GET /api/v1/investigations`, `GET /api/v1/investigations/{id}`, `POST /api/v1/investigations/{id}/verify`
- **Experiments:** `POST /api/v1/experiments`, `POST /api/v1/experiments/{id}/run`, `GET /api/v1/experiments`, `GET /api/v1/experiments/compare`, `GET /api/v1/experiments/{id}`, `GET /api/v1/experiments/{id}/results`, `GET /api/v1/experiments/{id}/export`
