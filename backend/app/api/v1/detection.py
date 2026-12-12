from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
import numpy as np
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.database.session import get_db
from app.detection.ml_engine import (
    FEATURE_SCHEMA_VERSION,
    MODEL_SCORING_SPEC,
    SUPPORTED_MODEL_TYPES,
    SentinelMLPipeline,
    extract_dataset_feature_matrix,
    statistical_deviation_scores,
)
from app.models.auth import User
from app.models.detection import DetectionResult, ModelRegistry, ModelVersion
from app.models.ingestion import SecurityEvent
from app.services.audit import record_audit_log

router = APIRouter(prefix="/detection", tags=["ML Detection"])


class TrainModelRequest(BaseModel):
    dataset_id: str
    model_name: Optional[str] = None
    model_type: str = "isolation_forest"  # isolation_forest | one_class_svm | random_forest
    random_seed: int = 42


class RunDetectionRequest(BaseModel):
    dataset_id: str
    model_version_id: Optional[str] = None


@router.get("/models")
def list_models(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    versions = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).all()
    registries = {r.id: r for r in db.query(ModelRegistry).all()}
    return {
        "items": [
            {
                "id": v.id,
                "model_id": v.model_id,
                "model_name": registries[v.model_id].name if v.model_id in registries else "unknown",
                "model_type": (v.hyperparameters or {}).get("model_type", registries[v.model_id].model_type if v.model_id in registries else "unknown"),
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
    if payload.model_type not in SUPPORTED_MODEL_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported model_type '{payload.model_type}'. Supported: {sorted(SUPPORTED_MODEL_TYPES)}",
        )

    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.dataset_id == payload.dataset_id)
        .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.created_at.asc())
        .all()
    )
    if len(events) < 2:
        raise HTTPException(status_code=400, detail="Need at least 2 ingested events in dataset to train a model")

    if payload.model_type == "random_forest":
        labeled_events = [ev for ev in events if ev.label is not None and str(ev.label).strip() != ""]
        if not labeled_events:
            raise HTTPException(
                status_code=400,
                detail="Random Forest requires labeled training events; dataset has no labels.",
            )

    X, _, diagnostics = extract_dataset_feature_matrix(events)
    y = np.array(
        [1 if str(ev.label or "").strip().lower() in ("1", "malicious", "attack", "anomaly", "true") else 0 for ev in events]
    )

    pipe = SentinelMLPipeline(model_type=payload.model_type, random_seed=payload.random_seed)
    try:
        fit_meta = pipe.fit(X, y)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    model_name = payload.model_name or f"sentinelx-{payload.model_type}"
    reg = db.query(ModelRegistry).filter(ModelRegistry.name == model_name).first()
    if not reg:
        reg = ModelRegistry(name=model_name, model_type=fit_meta["model_type"], description=f"Channel A {fit_meta['model_type']} detector")
        db.add(reg)
        db.flush()

    existing_count = db.query(ModelVersion).filter(ModelVersion.model_id == reg.id).count()
    version_tag = f"v{existing_count + 1}.0"
    artifact_path = pipe.save(f"{model_name}_{version_tag}.joblib")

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
        details={"model_type": fit_meta["model_type"], "samples": fit_meta["samples"], "diagnostics": diagnostics},
    )
    db.commit()
    return {
        "model_version_id": mv.id,
        "model_name": model_name,
        "version_tag": version_tag,
        **fit_meta,
    }


@router.post("/run")
def run_detection(
    payload: RunDetectionRequest,
    current_user: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.dataset_id == payload.dataset_id)
        .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.created_at.asc())
        .all()
    )
    if not events:
        raise HTTPException(status_code=404, detail="No events found for dataset")

    mv: Optional[ModelVersion] = None
    if payload.model_version_id:
        mv = db.query(ModelVersion).filter(ModelVersion.id == payload.model_version_id).first()
        if not mv:
            raise HTTPException(status_code=404, detail="Model version not found")
    else:
        mv = db.query(ModelVersion).filter(ModelVersion.is_active == True).order_by(ModelVersion.created_at.desc()).first()  # noqa: E712

    X, named_list, diagnostics = extract_dataset_feature_matrix(events)

    results_out = []
    model_type_used = "statistical_baseline"
    if mv:
        pipe = SentinelMLPipeline.load(mv.artifact_path)
        model_type_used = pipe.model_type
        for ev, vec, named in zip(events, X, named_list):
            out = pipe.predict_one(vec, named)
            dr = DetectionResult(
                event_id=ev.id,
                model_version_id=mv.id,
                anomaly_score=out.anomaly_score,
                is_anomalous=out.is_anomalous,
                risk_level=out.risk_level,
                feature_contributions={
                    "raw_decision_score": out.raw_decision_score,
                    "scoring_method": out.scoring_method,
                    "feature_z_scores": out.feature_contributions,
                },
            )
            db.add(dr)
            results_out.append(
                {
                    "event_id": ev.id,
                    "anomaly_score": out.anomaly_score,
                    "raw_decision_score": out.raw_decision_score,
                    "is_anomalous": out.is_anomalous,
                    "risk_level": out.risk_level,
                    "scoring_method": out.scoring_method,
                }
            )
    else:
        scores = statistical_deviation_scores(X)
        for ev, sc in zip(events, scores):
            is_anom = sc >= 0.65
            risk = "high" if sc >= 0.75 else ("medium" if sc >= 0.5 else "low")
            dr = DetectionResult(
                event_id=ev.id,
                model_version_id=None,
                anomaly_score=sc,
                is_anomalous=is_anom,
                risk_level=risk,
                feature_contributions={"scoring_method": "statistical_zscore"},
            )
            db.add(dr)
            results_out.append({"event_id": ev.id, "anomaly_score": sc, "is_anomalous": is_anom, "risk_level": risk})

    db.commit()
    anomalous_count = sum(1 for r in results_out if r["is_anomalous"])
    return {
        "dataset_id": payload.dataset_id,
        "model_version_id": mv.id if mv else None,
        "model_type": model_type_used,
        "mode": mv.version_tag if mv else "statistical_baseline",
        "evaluated": len(results_out),
        "anomalous_count": anomalous_count,
        "feature_diagnostics": diagnostics,
        "scoring_spec": MODEL_SCORING_SPEC.get(model_type_used),
        "results": results_out[:100],
    }


@router.get("/results")
def get_detection_results(
    dataset_id: Optional[str] = None,
    model_version_id: Optional[str] = None,
    latest_only: bool = False,
    limit: int = 100,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    q = db.query(DetectionResult, SecurityEvent.dataset_id).join(
        SecurityEvent, SecurityEvent.id == DetectionResult.event_id
    )
    if dataset_id:
        q = q.filter(SecurityEvent.dataset_id == dataset_id)
    if model_version_id:
        q = q.filter(DetectionResult.model_version_id == model_version_id)

    if latest_only and not model_version_id:
        latest_row = q.order_by(DetectionResult.created_at.desc()).first()
        if latest_row and latest_row[0].model_version_id:
            q = q.filter(DetectionResult.model_version_id == latest_row[0].model_version_id)

    rows = q.order_by(DetectionResult.created_at.desc()).limit(min(limit, 300)).all()
    versions = {v.id: v for v in db.query(ModelVersion).all()}
    registries = {r.id: r for r in db.query(ModelRegistry).all()}

    items = []
    for r, ev_ds_id in rows:
        mv = versions.get(r.model_version_id) if r.model_version_id else None
        reg = registries.get(mv.model_id) if mv else None
        mtype = (mv.hyperparameters or {}).get("model_type") if mv else "statistical_baseline"
        items.append(
            {
                "id": r.id,
                "event_id": r.event_id,
                "dataset_id": ev_ds_id,
                "model_version_id": r.model_version_id,
                "model_type": mtype,
                "model_name": reg.name if reg else "statistical_baseline",
                "version_tag": mv.version_tag if mv else "baseline",
                "anomaly_score": r.anomaly_score,
                "is_anomalous": r.is_anomalous,
                "risk_level": r.risk_level,
                "feature_contributions": r.feature_contributions,
                "created_at": r.created_at.isoformat(),
            }
        )
    return {"items": items}
