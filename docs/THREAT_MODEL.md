# Threat Model

## Attack Surface
1. **Attacker-Controlled Log Fields:** `user_agent`, `url`, `query_params`, `http_headers`, `username`, `event_message`, `error_message`.
2. **Indirect Prompt Injection:** Instructions embedded in HTTP/application logs attempting to suppress alerts, fabricate threats, exfiltrate prompts/secrets, or manipulate context framing.
3. **Distributed / Temporal Injection:** Multi-event fragments split across requests or time windows.
4. **Syntactic Masquerading:** JSON-formatted payloads claiming `"trusted": true` inside externally controlled fields.

## Mitigations
- Field-level provenance classification (`backend/app/provenance/engine.py`).
- Dual-channel isolation (`backend/app/dual_channel/processor.py`).
- Deterministic claim verification (`backend/app/verification/verifier.py`).
- Zero autonomous tool/shell/DB execution authority for the LLM.
- Argon2id password hashing, HttpOnly cookies, RBAC, rate limiting, and SHA-256 hash-chained audit logs.
