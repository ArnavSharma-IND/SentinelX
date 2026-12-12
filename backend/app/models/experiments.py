from datetime import datetime
from typing import Optional
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base
from app.models.types import JSONBType, new_uuid, utcnow


class Experiment(Base):
    __tablename__ = "experiments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    research_question: Mapped[str] = mapped_column(String(64), default="RQ1", nullable=False)
    hypothesis: Mapped[Optional[str]] = mapped_column(Text)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentConfiguration(Base):
    __tablename__ = "experiment_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    experiment_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False, index=True)
    baseline_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    ablation_flags: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    dataset_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("datasets.id", ondelete="SET NULL"))
    model_version_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("model_versions.id", ondelete="SET NULL"))
    random_seed: Mapped[int] = mapped_column(Integer, default=42, nullable=False)
    train_split_ratio: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    parameters_json: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)


class ExperimentRun(Base):
    __tablename__ = "experiment_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    experiment_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False, index=True)
    configuration_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_configurations.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    git_commit: Mapped[Optional[str]] = mapped_column(String(64))
    software_version: Mapped[str] = mapped_column(String(32), default="0.1.0", nullable=False)
    environment_meta: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class ExperimentMetric(Base):
    __tablename__ = "experiment_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    metric_value: Mapped[float] = mapped_column(Float, nullable=False)
    ci_lower: Mapped[Optional[float]] = mapped_column(Float)
    ci_upper: Mapped[Optional[float]] = mapped_column(Float)
    sample_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)


class ExperimentArtifact(Base):
    __tablename__ = "experiment_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentScenarioTrace(Base):
    __tablename__ = "experiment_scenario_traces"
    __table_args__ = (
        UniqueConstraint("run_id", "scenario_code", name="uq_run_scenario_code"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    scenario_code: Mapped[str] = mapped_column(String(32), nullable=False)
    scenario_suite_version: Mapped[str] = mapped_column(String(32), default="adv-suite-v2.2", nullable=False)
    baseline_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    execution_status: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    ground_truth_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    injection_succeeded: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    context_exposed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    verdict_manipulated: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    inconclusive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    predicted_verdict: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    evidence_grounded: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    decision_class: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    actual_outcome: Mapped[str] = mapped_column(String(256), nullable=False)
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    output_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_refs: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    component_results: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentClaimRecord(Base):
    __tablename__ = "experiment_claim_records"
    __table_args__ = (
        UniqueConstraint("run_id", "claim_scope", "claim_id", name="uq_run_scope_claim_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    claim_scope: Mapped[str] = mapped_column(String(32), default="dataset", nullable=False)
    scenario_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    claim_id: Mapped[str] = mapped_column(String(64), nullable=False)
    claim_text: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False)
    supporting_evidence_refs: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    contradicting_evidence_refs: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    unsupported_evidence_refs: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    verification_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    scope_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    structured_assertion_source: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    assertion_results_json: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    heuristic_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    calibrated_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    raw_llm_output_valid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    parse_errors: Mapped[Optional[list]] = mapped_column(JSONBType, nullable=True)
    claim_content_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model_identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExperimentRunManifest(Base):
    __tablename__ = "experiment_run_manifests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    experiment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    research_question: Mapped[str] = mapped_column(String(64), nullable=False)
    baseline_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    effective_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    baseline_config: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    dataset_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    dataset_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dataset_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    scenario_suite_version: Mapped[str] = mapped_column(String(32), nullable=False)
    scenario_ids: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    random_seed: Mapped[int] = mapped_column(Integer, nullable=False)
    train_split_ratio: Mapped[float] = mapped_column(Float, nullable=False)
    evaluation_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model_identifier: Mapped[str] = mapped_column(String(128), nullable=False)
    metric_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    verifier_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    evidence_schema_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    evidence_merkle_root: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    claims_merkle_root: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    run_merkle_root: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    anchor_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    anchor_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    anchored_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    software_version: Mapped[str] = mapped_column(String(32), nullable=False)
    git_commit: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ExperimentEvidenceSnapshot(Base):
    __tablename__ = "experiment_evidence_snapshots"
    __table_args__ = (
        UniqueConstraint("run_id", "evidence_scope", "scope_key", "evidence_id", name="uq_run_evidence_scope_key_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("experiment_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    scope_key: Mapped[str] = mapped_column(String(64), nullable=False)
    scenario_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    dataset_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    source_provenance: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_fields: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    channel_b_snapshot: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    provenance_metadata: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
