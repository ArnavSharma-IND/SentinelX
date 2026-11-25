from datetime import datetime
from typing import Optional
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base
from app.models.types import JSONBType, new_uuid, utcnow


class ProvenancePolicy(Base):
    __tablename__ = "provenance_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(512))
    rules_json: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProvenanceRecord(Base):
    __tablename__ = "provenance_records"
    __table_args__ = (
        Index("ix_prov_records_event", "event_id"),
        Index("ix_prov_records_channel", "channel_assignment"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    event_id: Mapped[str] = mapped_column(String(36), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False)
    field_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("event_fields.id", ondelete="CASCADE"))
    policy_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("provenance_policies.id", ondelete="SET NULL"))
    field_name: Mapped[str] = mapped_column(String(128), nullable=False)
    provenance_category: Mapped[str] = mapped_column(String(64), nullable=False)
    source_attribution: Mapped[str] = mapped_column(String(128), nullable=False)
    trust_level: Mapped[str] = mapped_column(String(32), nullable=False)
    channel_assignment: Mapped[str] = mapped_column(String(32), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(32), default="validated", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    transformation_history: Mapped[list] = mapped_column(JSONBType, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
