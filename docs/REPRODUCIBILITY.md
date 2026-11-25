# Reproducibility

- Every ML training run and experiment run persists `random_seed`, `feature_schema_version`, `software_version`, and `environment_meta`.
- Train/test splits are deterministically seeded before model fitting to prevent data leakage.
- Experiment outputs are saved as SHA-256-hashed JSON artifacts and exportable as CSV.
