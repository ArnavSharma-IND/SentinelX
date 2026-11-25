# Data Provenance & Dual-Channel Design

## Provenance Categories
1. `collector_generated` (e.g., `timestamp`, `source_id`) — `channel_a` (semi-trusted)
2. `system_generated` (e.g., `source_ip`, `destination_port`, `protocol`) — `channel_a` (trusted_structured)
3. `application_generated` (e.g., `status_code`, `method`, `event_type`) — `channel_a` (semi-trusted)
4. `externally_controlled` (e.g., `user_agent`, `url`, `http_headers`, `event_message`) — `channel_b` (untrusted)
5. `derived` (e.g., `drain_template`, `anomaly_score`) — `channel_a` (semi-trusted)
6. `unknown` — conservatively routed to `channel_b` (untrusted)

## Controlled Information Flow
Only validated Channel A telemetry, sanitized `[EVIDENCE_REF:<id>:<field>]` pointers, and deterministic Channel B contamination indicators cross into the investigation context. Raw untrusted instructions never enter the system prompt or gain execution authority.
