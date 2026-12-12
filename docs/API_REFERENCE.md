# SentinelX API Reference

Base URL: `/api/v1` (JWT/cookie authentication via `get_current_user` and `require_roles`).

| Group | Endpoint | Method | Purpose |
|---|---|---|---|
| Health | `/health` | `GET` | Service & DB health check |
| Auth | `/auth/register`, `/auth/login`, `/auth/logout`, `/auth/me`, `/auth/audit-logs` | `POST`/`GET` | Registration, login, session, audit trail |
| Datasets | `/datasets/upload`, `/datasets`, `/datasets/{id}`, `/datasets/adapters` | `POST`/`GET`/`DELETE` | Upload & manage datasets and adapters |
| Ingestion | `/ingestion/start`, `/ingestion`, `/ingestion/{job_id}` | `POST`/`GET` | Parse raw files into `SecurityEvent` records |
| Events | `/events`, `/events/{event_id}` | `GET` | Query parsed events & raw payloads |
| Provenance | `/provenance/policies`, `/provenance/classify`, `/provenance/{event_id}` | `GET`/`POST` | Field provenance & Channel A/B inspection |
| Detection | `/detection/models`, `/detection/train`, `/detection/run`, `/detection/results` | `GET`/`POST` | Train/run ML detectors & inspect scores |
| Correlation | `/correlation/run`, `/correlation`, `/correlation/{graph_id}` | `POST`/`GET` | Generate & inspect correlation graphs |
| Investigations | `/investigations`, `/investigations/{id}`, `/investigations/{id}/verify` | `POST`/`GET` | Run AI investigation & deterministic verification |
| Experiments | `/experiments`, `/experiments/{id}/run`, `/experiments/compare`, `/experiments/runs/{run_id}/audit`, `/experiments/runs/{run_id}/traces`, `/experiments/{id}/export` | `POST`/`GET` | Research Lab execution, `v2.4`/`v2.5` audit, CSV export |

## Error Handling
- `401`: Invalid/missing credentials.
- `403`: Insufficient role or non-owner access.
- `404`: Missing resource.
- `422`: Validation/UUID format error.
- `502` / `503`: Explicit live LLM provider failure (`LLMProviderError`) or missing live credentials (`LLMConfigurationError`) — no silent fallback to offline mode.
