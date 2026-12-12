# SentinelX Security & Threat Model

## Threat Model & Trust Boundaries
- **Untrusted Log Text (Channel B):** Raw log messages, URLs, headers, and user-agent strings may contain prompt-injection payloads. SentinelX isolates Channel B from ML feature vectors and tags untrusted spans before LLM context assembly.
- **Trusted Telemetry (Channel A):** Normalized timestamps, IPs, ports, protocols, and status codes form the structured evidence substrate for detection and deterministic claim verification.

## Access Control & Input Protection
- **Authentication:** Password hashing, JWT access/refresh tokens, HTTP-only cookie + Bearer support.
- **Authorization:** Role-based (`admin`, `researcher`, `analyst`) plus ownership enforcement (`_authorize_experiment_access`, `_authorize_run_access`).
- **Upload Safety:** Extension allowlist (`ALLOWED_EXTENSIONS`), size cap (`MAX_UPLOAD_MB`), filename sanitization (`os.path.basename`).

## Known Security Limitations
1. **Default Dev Secrets:** `SECRET_KEY` and `SENTINELX_INTEGRITY_HMAC_KEY` in `config.py` use development defaults and must be overridden via environment variables in production.
2. **Local HMAC Anchor Storage:** `integrity_anchors.jsonl` resides on the local filesystem; production deployments require off-host WORM/append-only replication to defend against a root host compromise.
3. **Offline Proxy Mode:** Default `LLM_PROVIDER=offline` runs deterministic local analysis and does not test live external LLM compliance.
