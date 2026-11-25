from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.auth import User
from app.models.provenance import ProvenancePolicy, ProvenanceRecord
from app.provenance.engine import DEFAULT_POLICY_RULES, classify_field_provenance

router = APIRouter(prefix="/provenance", tags=["Provenance"])


class ClassifyFieldRequest(BaseModel):
    fields: dict[str, Any]
    parser_name: str = "generic"


@router.get("/policies")
def get_provenance_policies(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    policies = db.query(ProvenancePolicy).all()
    if not policies:
        return {
            "items": [
                {
                    "id": "default",
                    "name": "SentinelX Default Provenance Policy",
                    "description": "Separates collector/system/application structured fields (Channel A) from externally controlled/unknown text (Channel B).",
                    "rules": DEFAULT_POLICY_RULES,
                    "is_active": True,
                }
            ]
        }
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "rules": p.rules_json,
                "is_active": p.is_active,
            }
            for p in policies
        ]
    }


@router.post("/classify")
def classify_fields(payload: ClassifyFieldRequest, _: User = Depends(get_current_user)) -> dict:
    decisions = {}
    for fname, val in payload.fields.items():
        d = classify_field_provenance(fname, val, parser_name=payload.parser_name)
        decisions[fname] = {
            "provenance_category": d.provenance_category,
            "source_attribution": d.source_attribution,
            "trust_level": d.trust_level,
            "channel_assignment": d.channel_assignment,
            "validation_status": d.validation_status,
            "confidence": d.confidence,
            "transformation_history": d.transformation_history,
        }
    return {"decisions": decisions}


@router.get("/{event_id}")
def get_event_provenance(event_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    records = db.query(ProvenanceRecord).filter(ProvenanceRecord.event_id == event_id).all()
    if not records:
        raise HTTPException(status_code=404, detail="No provenance records found for event")
    return {
        "event_id": event_id,
        "records": [
            {
                "id": r.id,
                "field_name": r.field_name,
                "provenance_category": r.provenance_category,
                "source_attribution": r.source_attribution,
                "trust_level": r.trust_level,
                "channel_assignment": r.channel_assignment,
                "validation_status": r.validation_status,
                "confidence": r.confidence,
                "transformation_history": r.transformation_history,
            }
            for r in records
        ],
    }
