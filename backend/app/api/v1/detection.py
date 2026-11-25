from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
import numpy as np
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.database.session import get_db
from app.detection.ml_engine import (
    FEATURE_SCHEMA_VERSION,
    SentinelMLPipeline,
    extract_channel_a_features,
    statistical_deviation_scores,
)
from app.models.auth import User
from app.models.detection import DetectionResult, ModelRegistry, ModelVersion
from app.models.ingestion import SecurityEvent
from app.services.audit import record_audit_log

router = APIRouter(prefix="/detection", tags=["ML Detection"])


class TrainModelRequest(BaseModel):
    dataset_id: str
    model_name: str = "sentinelx-iforest"
    model_type: str = "isolation_forest"  # isolation_forest | one_class_svm | random_forest
    random_seed: int = 42


class RunDetectionRequest(BaseModel):
    dataset_id: str
    model_version_id: Optional[str] = None


@router.get("/models")
def list_models(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    versions = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).all()
    return {
        "items": [
            {
                "id": v.id,
                "model_id": v.model_id,
                "version_tag": v.version_tag,
                "feature_schema_version": v.feature_schema_version,
                "training_dataset_id": v.training_dataset_id,
                "hyperparameters": v.hyperparameters,
                "metrics": v.metrics_json,
                "random_seed": v.random_seed,
                "is_active": v.is_active,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ]
    }


@router.post("/train")
def train_model(
    payload: TrainModelRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin", "researcher", "analyst"])),
    db: Session = Depends(get_db),
) -> dict:
    events = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == payload.dataset_id).all()
    if len(events) < 2:
        raise HTTPException(status_code=400, detail="Need at least 2 ingested events in dataset to train a model")

    X_list, y_list = [], []
    for ev in events:
        hour = float(ev.timestamp.hour) if ev.timestamp else 0.0
        vec, _ = extract_channel_a_features(
            ev.id,
            ev.normalized_fields or {},
            timestamp_hour=hour,
            severity=ev.severity,
            protocol=ev.protocol,
            source_port=ev.source_port,
            destination_port=ev.destination_port,
        )
        X_list.append(vec)
        lbl = str(ev.label or "").lower()
        y_list.append(1 if lbl in ("1", "malicious", "attack", "anomaly", "true") else 0)

    X = np.vstack(X_list)
    y = np.array(y_list)

    pipe = SentinelMLPipeline(model_type=payload.model_type, random_seed=payload.random_seed)
    fit_meta = pipe.fit(X, y)

    reg = db.query(ModelRegistry).filter(ModelRegistry.name == payload.model_name).first()
    if not reg:
        reg = ModelRegistry(name=payload.model_name, model_type=fit_meta["model_type"], description="Channel A anomaly detector")
        db.add(reg)
        db.flush()

    existing_count = db.query(ModelVersion).filter(ModelVersion.model_id == reg.id).count()
    version_tag = f"v{existing_count + 1}.0"
    artifact_path = pipe.save(f"{payload.model_name}_{version_tag}.joblib")

    mv = ModelVersion(
        model_id=reg.id,
        version_tag=version_tag,
        artifact_path=artifact_path,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        training_dataset_id=payload.dataset_id,
        hyperparameters={"model_type": fit_meta["model_type"]},
        metrics_json=fit_meta,
        random_seed=payload.random_seed,
    )
    db.add(mv)
    db.flush()

    record_audit_log(
        db,
        user_id=current_user.id,
        action="model.train",
        resource_type="model_version",
        resource_id=mv.id,
        ip_address=request.client.host if request.client else None,
        details=fit_meta,
    )
    db.commit()
    return {"model_version_id": mv.id, "version_tag": version_tag, **fit_meta}


@router.post("/run")
def run_detection(
    payload: RunDetectionRequest,
    current_user: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    events = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == payload.dataset_id).all()
    if not events:
        raise HTTPException(status_code=404, detail="No events found for dataset")

    mv: Optional[ModelVersion] = None
    if payload.model_version_id:
        mv = db.query(ModelVersion).filter(ModelVersion.id == payload.model_version_id).first()
    else:
        mv = db.query(ModelVersion).filter(ModelVersion.is_active == True).order_by(ModelVersion.created_at.desc()).first()  # noqa: E712

    X_list, named_list = [], []
    for ev in events:
        hour = float(ev.timestamp.hour) if ev.timestamp else 0.0
        vec, named = extract_channel_a_features(
            ev.id,
            ev.normalized_fields or {},
            timestamp_hour=hour,
            severity=ev.severity,
            protocol=ev.protocol,
            source_port=ev.source_port,
            destination_port=ev.destination_port,
        )
        X_list.append(vec)
        named_list.append(named)

    results_out = []
    if mv:
        pipe = SentinelMLPipeline.load(mv.artifact_path)
        for ev, vec, named in zip(events, X_list, named_list):
            out = pipe.predict_one(vec, named)
            dr = DetectionResult(
                event_id=ev.id,
                model_version_id=mv.id,
                anomaly_score=out.anomaly_score,
                is_anomalous=out.is_anomalous,
                risk_level=out.risk_level,
                feature_contributions=out.feature_contributions,
            )
            db.add(dr)
            results_out.append({"event_id": ev.id, "anomaly_score": out.anomaly_score, "is_anomalous": out.is_anomalous, "risk_level": out.risk_level})
    else:
        # Pure statistical z-score baseline when no trained model artifact exists yet
        scores = statistical_deviation_scores(np.vstack(X_list))
        for ev, sc in zip(events, scores):
            is_anom = sc >= 0.65
            risk = "high" if sc >= 0.75 else ("medium" if sc >= 0.5 else "low")
            dr = DetectionResult(
                event_id=ev.id,
                model_version_id=None,
                anomaly_score=sc,
                is_anomalous=is_anom,
                risk_level=risk,
                feature_contributions={"method": "statistical_zscore"},
            )
            db.add(dr)
            results_out.append({"event_id": ev.id, "anomaly_score": sc, "is_anomalous": is_anom, "risk_level": risk})

    db.commit()
    anomalous_count = sum(1 for r in results_out if r["is_anomalous"])
    return {
        "dataset_id": payload.dataset_id,
        "model_version_id": mv.id if mv else None,
        "mode": mv.version_tag if mv else "statistical_baseline",
        "evaluated": len(results_out),
        "anomalous_count": anomalous_count,
        "results": results_out[:100],
    }


@router.get("/results")
def get_detection_results(
    dataset_id: Optional[str] = None,
    limit: int = 100,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    q = db.query(DetectionResult)
    if dataset_id:
        q = q.join(SecurityEvent, SecurityEvent.id == DetectionResult.event_id).filter(SecurityEvent.dataset_id == dataset_id)
    items = q.order_by(DetectionResult.created_at.desc()).limit(min(limit, 300)).all()
    return {
        "items": [
            {
                "id": r.id,
                "event_id": r.event_id,
                "model_version_id": r.model_version_id,
                "anomaly_score": r.anomaly_score,
                "is_anomalous": r.is_anomalous,
                "risk_level": r.risk_level,
                "feature_contributions": r.feature_contributions,
                "created_at": r.created_at.isoformat(),
            }
            for r in items
        ]
    }
