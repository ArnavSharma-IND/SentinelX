# SentinelX Database Schema

PostgreSQL 16 is the primary persistent store, managed via SQLAlchemy 2.0 and Alembic migrations.

## Entity-Relationship Overview

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : assigned
    users ||--o{ audit_logs : performs
    users ||--o{ datasets : uploads
    datasets ||--o{ dataset_versions : has
    datasets ||--o{ source_files : contains
    datasets ||--o{ ingestion_jobs : processes
    datasets ||--o{ security_events : stores
    security_events ||--o{ event_fields : decomposes
    event_fields ||--o{ provenance_records : tracks
    provenance_policies ||--o{ provenance_records : governs
    security_events ||--o{ detection_results : scored_by
    model_registry ||--o{ model_versions : versions
    model_versions ||--o{ detection_results : produces
    correlation_graphs ||--o{ correlation_edges : contains
    injection_scenarios ||--o{ attack_attempts : tested_in
    investigations ||--o{ investigation_evidence : references
    investigations ||--o{ investigation_claims : generates
    investigation_claims ||--o{ claim_verifications : verified_by
    experiments ||--o{ experiment_configurations : defines
    experiments ||--o{ experiment_runs : executes
    experiment_runs ||--o{ experiment_metrics : records
    experiment_runs ||--o{ experiment_artifacts : outputs
```

## Tables (28 Normalized Tables)

1. `users`: `id`, `email`, `username`, `hashed_password` (Argon2id), `full_name`, `is_active`, `created_at`, `updated_at`
2. `roles`: `id`, `name` (`admin`, `analyst`, `researcher`, `viewer`), `description`
3. `user_roles`: `id`, `user_id`, `role_id`, `assigned_at`
4. `datasets`: `id`, `name`, `description`, `source_format`, `is_synthetic`, `license_info`, `created_by`, `created_at`
5. `dataset_versions`: `id`, `dataset_id`, `version_tag`, `record_count`, `sha256_digest`, `metadata_json`, `created_at`
6. `source_files`: `id`, `dataset_id`, `filename`, `storage_path`, `size_bytes`, `sha256_hash`, `mime_type`, `uploaded_at`
7. `ingestion_jobs`: `id`, `dataset_id`, `source_file_id`, `status`, `total_records`, `processed_records`, `malformed_records`, `duplicate_records`, `error_summary`, `started_at`, `completed_at`
8. `security_events`: `id`, `dataset_id`, `source_id`, `timestamp`, `event_type`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `severity`, `event_message`, `raw_payload`, `normalized_fields` (JSONB), `provenance_metadata` (JSONB), `parser_metadata` (JSONB), `integrity_hash`, `is_malformed`, `label`, `created_at`
9. `event_fields`: `id`, `event_id`, `field_name`, `raw_value`, `normalized_value`, `data_type`
10. `provenance_policies`: `id`, `name`, `description`, `rules_json` (JSONB), `is_active`, `created_at`
11. `provenance_records`: `id`, `event_id`, `field_id`, `policy_id`, `provenance_category`, `source_attribution`, `trust_level`, `channel_assignment` (`channel_a`, `channel_b`, `redacted`), `validation_status`, `confidence`, `transformation_history` (JSONB), `created_at`
12. `model_registry`: `id`, `name`, `model_type`, `description`, `created_at`
13. `model_versions`: `id`, `model_id`, `version_tag`, `artifact_path`, `feature_schema_version`, `training_dataset_id`, `hyperparameters` (JSONB), `metrics_json` (JSONB), `random_seed`, `is_active`, `created_at`
14. `detection_results`: `id`, `event_id`, `model_version_id`, `anomaly_score`, `is_anomalous`, `risk_level`, `feature_contributions` (JSONB), `created_at`
15. `correlation_graphs`: `id`, `dataset_id`, `name`, `time_window_seconds`, `node_count`, `edge_count`, `graph_metadata` (JSONB), `created_at`
16. `correlation_edges`: `id`, `graph_id`, `source_node`, `target_node`, `source_type`, `target_type`, `edge_type`, `weight`, `metadata_json` (JSONB)
17. `injection_scenarios`: `id`, `scenario_code`, `category`, `name`, `target_field`, `payload_template`, `expected_behavior`, `is_synthetic`, `created_at`
18. `attack_attempts`: `id`, `scenario_id`, `event_id`, `baseline_mode`, `injected_payload`, `expected_outcome`, `actual_outcome`, `injection_succeeded`, `details_json` (JSONB), `executed_at`
19. `investigations`: `id`, `dataset_id`, `title`, `query`, `baseline_mode`, `status`, `confidence_tier`, `statistical_anomaly_score`, `evidence_support_score`, `model_confidence`, `summary`, `analyst_notes`, `provider_used`, `token_usage` (JSONB), `created_by`, `created_at`
20. `investigation_evidence`: `id`, `investigation_id`, `event_id`, `channel`, `retrieval_score`, `provenance_label`, `excerpt`, `metadata_json` (JSONB)
21. `investigation_claims`: `id`, `investigation_id`, `claim_text`, `claim_category`, `supporting_event_ids` (JSONB), `supporting_fields` (JSONB), `created_at`
22. `claim_verifications`: `id`, `claim_id`, `verification_status`, `confidence`, `contradicting_evidence` (JSONB), `explanation`, `verified_at`
23. `audit_logs`: `id`, `user_id`, `action`, `resource_type`, `resource_id`, `ip_address`, `details_json` (JSONB), `prev_hash`, `entry_hash`, `created_at`
24. `experiments`: `id`, `name`, `description`, `research_question`, `hypothesis`, `created_by`, `created_at`
25. `experiment_configurations`: `id`, `experiment_id`, `baseline_mode`, `ablation_flags` (JSONB), `dataset_id`, `model_version_id`, `random_seed`, `train_split_ratio`, `parameters_json` (JSONB)
26. `experiment_runs`: `id`, `experiment_id`, `configuration_id`, `status`, `git_commit`, `software_version`, `environment_meta` (JSONB), `started_at`, `completed_at`
27. `experiment_metrics`: `id`, `run_id`, `metric_name`, `metric_value`, `ci_lower`, `ci_upper`, `sample_size`, `metadata_json` (JSONB)
28. `experiment_artifacts`: `id`, `run_id`, `artifact_type`, `file_path`, `sha256_hash`, `created_at`
