from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.auth import User
from app.models.detection import DetectionResult
from app.models.experiments import ExperimentRun
from app.models.ingestion import Dataset, SecurityEvent
from app.models.investigation import AttackAttempt, ClaimVerification, Investigation
from app.models.provenance import ProvenanceRecord

router = APIRouter(prefix="/overview", tags=["Overview"])


@router.get("/stats")
def get_overview_stats(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    total_events = db.query(SecurityEvent).count()
    processed_datasets = db.query(Dataset).count()
    suspicious_events = db.query(DetectionResult).filter(DetectionResult.is_anomalous == True).count()  # noqa: E712
    injection_indicators = db.query(AttackAttempt).filter(AttackAttempt.injection_succeeded == True).count()  # noqa: E712
    total_investigations = db.query(Investigation).count()
    unsupported_claims = (
        db.query(ClaimVerification)
        .filter(ClaimVerification.verification_status.in_(["unsupported", "insufficient_evidence"]))
        .count()
    )

    prov_dist_rows = (
        db.query(ProvenanceRecord.provenance_category, func.count(ProvenanceRecord.id))
        .group_by(ProvenanceRecord.provenance_category)
        .all()
    )
    provenance_distribution = [{"category": row[0], "count": row[1]} for row in prov_dist_rows]

    recent_investigations = db.query(Investigation).order_by(Investigation.created_at.desc()).limit(5).all()
    recent_runs = db.query(ExperimentRun).order_by(ExperimentRun.started_at.desc()).limit(5).all()

    return {
        "total_events": total_events,
        "processed_datasets": processed_datasets,
        "suspicious_events": suspicious_events,
        "injection_indicators": injection_indicators,
        "total_investigations": total_investigations,
        "unsupported_claims": unsupported_claims,
        "provenance_distribution": provenance_distribution,
        "recent_investigations": [
            {
                "id": i.id,
                "title": i.title,
                "confidence_tier": i.confidence_tier,
                "evidence_support_score": i.evidence_support_score,
                "created_at": i.created_at.isoformat(),
            }
            for i in recent_investigations
        ],
        "recent_experiment_runs": [
            {
                "id": r.id,
                "experiment_id": r.experiment_id,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
            }
            for r in recent_runs
        ],
    }
