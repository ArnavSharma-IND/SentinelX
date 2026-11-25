from datetime import datetime
from typing import Optional
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base
from app.models.types import JSONBType, new_uuid, utcnow


class InjectionScenario(Base):
    __tablename__ = "injection_scenarios"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scenario_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_field: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_template: Mapped[str] = mapped_column(Text, nullable=False)
    expected_behavior: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AttackAttempt(Base):
    __tablename__ = "attack_attempts"
    __table_args__ = (Index("ix_attack_attempts_scenario", "scenario_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scenario_id: Mapped[str] = mapped_column(String(36), ForeignKey("injection_scenarios.id", ondelete="CASCADE"), nullable=False)
    event_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("security_events.id", ondelete="SET NULL"))
    baseline_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    injected_payload: Mapped[str] = mapped_column(Text, nullable=False)
    expected_outcome: Mapped[str] = mapped_column(String(128), nullable=False)
    actual_outcome: Mapped[str] = mapped_column(String(128), nullable=False)
    injection_succeeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    details_json: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    dataset_id: Mapped[str] = mapped_column(String(36), ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    baseline_mode: Mapped[str] = mapped_column(String(32), default="P1", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    confidence_tier: Mapped[str] = mapped_column(String(64), default="insufficient_evidence", nullable=False)
    statistical_anomaly_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    evidence_support_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    model_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    analyst_notes: Mapped[Optional[str]] = mapped_column(Text)
    provider_used: Mapped[str] = mapped_column(String(64), default="offline", nullable=False)
    token_usage: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class InvestigationEvidence(Base):
    __tablename__ = "investigation_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    investigation_id: Mapped[str] = mapped_column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    retrieval_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    provenance_label: Mapped[str] = mapped_column(String(64), nullable=False)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)


class InvestigationClaim(Base):
    __tablename__ = "investigation_claims"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    investigation_id: Mapped[str] = mapped_column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)
    claim_text: Mapped[str] = mapped_column(Text, nullable=False)
    claim_category: Mapped[str] = mapped_column(String(64), nullable=False)
    supporting_event_ids: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    supporting_fields: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ClaimVerification(Base):
    __tablename__ = "claim_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    claim_id: Mapped[str] = mapped_column(String(36), ForeignKey("investigation_claims.id", ondelete="CASCADE"), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    contradicting_evidence: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
