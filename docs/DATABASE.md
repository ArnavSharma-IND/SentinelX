# SentinelX Database & Integrity Architecture

## Core Entities (`backend/app/models/`)
- **Auth (`auth.py`):** `User`, `Role`, `UserRole`, `AuditLog`.
- **Ingestion (`ingestion.py`):** `Dataset`, `DatasetVersion`, `SourceFile`, `IngestionJob`, `SecurityEvent`.
- **Provenance (`provenance.py`):** `ProvenancePolicy`, `FieldProvenance`.
- **Detection (`detection.py`):** `MLModelRecord`, `DetectionResult`, `CorrelationGraph`.
- **Investigation (`investigation.py`):** `Investigation`, `InvestigationFinding`, `VerifiedClaim`.
- **Experiments (`experiments.py`):** `Experiment`, `ExperimentConfiguration`, `ExperimentRun`, `ExperimentRunManifest`, `ExperimentMetric`, `ExperimentScenarioTrace`, `ExperimentClaimRecord`, `ExperimentEvidenceSnapshot`, `ExperimentArtifact`.

## Migrations & Immutability (`backend/app/database/migrations.py`)
- `ensure_v24_schema` initializes/upgrades SQLite/PostgreSQL schemas and installs SQLite `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers on `experiment_evidence_snapshots`, `experiment_claim_records`, `experiment_run_manifests`, and `experiment_artifacts`.

## Cryptographic Integrity (`backend/app/experiments/integrity.py`)
- Per-snapshot SHA-256 (`content_sha256`), per-claim SHA-256 (`claim_content_sha256`), sorted Merkle roots (`evidence_merkle_root`, `claims_merkle_root`, `run_merkle_root`), and HMAC-SHA256 hash-chained external anchors (`integrity_anchors.jsonl`).
