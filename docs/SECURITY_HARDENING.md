# Security Hardening

- **Password Hashing:** Argon2id (`time_cost=2`, `memory_cost=65536`, `parallelism=2`).
- **Tokens:** Short-lived JWT access tokens + refresh tokens stored in `HttpOnly`, `SameSite=Lax` cookies (`Secure=True` in production).
- **RBAC:** Enforced server-side via `require_roles` across `admin`, `analyst`, `researcher`, `viewer`.
- **Upload Controls:** Extension allowlist (`.csv`, `.json`, `.jsonl`, `.ndjson`, `.log`, `.txt`), `os.path.basename` path-traversal prevention, `MAX_UPLOAD_MB` cap.
- **Headers & Rate Limiting:** `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `slowapi` rate limiting.
- **Container Hardening:** Multi-stage builds, non-root `sentinelx` user in backend/worker, internal Docker network, PostgreSQL & Redis not exposed publicly.
