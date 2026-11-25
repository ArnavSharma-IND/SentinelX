# ML Pipeline & LLM Security

## ML Pipeline (`backend/app/detection/ml_engine.py`)
- Feature Schema `v1.0`: 11 Channel A features (`source_port`, `destination_port`, `bytes_sent`, `bytes_received`, `status_code`, `flow_duration`, `total_fwd_packets`, `is_privileged_dst_port`, `severity_num`, `protocol_num`, `hour_of_day`).
- Models: `IsolationForest`, `OneClassSVM`, `RandomForestClassifier`, plus pure statistical z-score baseline.
- Versioned `joblib` artifacts with `random_seed` and `feature_schema_version`.

## LLM Security (`backend/app/investigation/llm_provider.py`, `backend/app/verification/verifier.py`)
- Provider-agnostic: `gemini`, `openai_compatible`, or documented `offline` deterministic mode.
- No shell/DB/policy mutation tools exposed to the LLM.
- Deterministic claim extraction and verification against original `SecurityEvent` records.
- Separate measurements: `statistical_anomaly_score`, `evidence_support_score`, `model_confidence`, and `confidence_tier` with abstention (`insufficient_evidence`, `conflicting_evidence`, `analyst_review_required`).
