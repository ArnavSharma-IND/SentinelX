import csv
import io
import platform
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.config import settings
from app.database.session import get_db
from app.experiments.runner import execute_experiment_run
from app.models.auth import User
from app.models.experiments import (
    Experiment,
    ExperimentArtifact,
    ExperimentConfiguration,
    ExperimentMetric,
    ExperimentRun,
)
from app.models.ingestion import SecurityEvent

router = APIRouter(prefix="/experiments", tags=["Research Experiments"])


class CreateExperimentRequest(BaseModel):
    name: str
    description: str | None = None
    research_question: str = "RQ1"
    hypothesis: str | None = None
    baseline_mode: str = "P1"
    dataset_id: str | None = None
    ablation_flags: dict[str, bool] = {}
    random_seed: int = 42
    train_split_ratio: float = 0.7


@router.post("")
def create_experiment(
    payload: CreateExperimentRequest,
    current_user: User = Depends(require_roles(["admin", "researcher", "analyst"])),
    db: Session = Depends(get_db),
) -> dict:
    exp = Experiment(
        name=payload.name,
        description=payload.description,
        research_question=payload.research_question,
        hypothesis=payload.hypothesis,
        created_by=current_user.id,
    )
    db.add(exp)
    db.flush()

    cfg = ExperimentConfiguration(
        experiment_id=exp.id,
        baseline_mode=payload.baseline_mode,
        ablation_flags=payload.ablation_flags,
        dataset_id=payload.dataset_id,
        random_seed=payload.random_seed,
        train_split_ratio=payload.train_split_ratio,
        parameters_json={"baseline_mode": payload.baseline_mode},
    )
    db.add(cfg)
    db.commit()
    return {"experiment_id": exp.id, "configuration_id": cfg.id, "name": exp.name, "baseline_mode": cfg.baseline_mode}


@router.post("/{experiment_id}/run")
def run_experiment(
    experiment_id: str,
    _: User = Depends(require_roles(["admin", "researcher", "analyst"])),
    db: Session = Depends(get_db),
) -> dict:
    exp = db.query(Experiment).filter(Experiment.id == experiment_id).first()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found")
    cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.experiment_id == exp.id).first()
    if not cfg:
        raise HTTPException(status_code=400, detail="Experiment configuration missing")

    q = db.query(SecurityEvent)
    if cfg.dataset_id:
        q = q.filter(SecurityEvent.dataset_id == cfg.dataset_id)
    events = q.limit(1000).all()
    if len(events) < 3:
        raise HTTPException(status_code=400, detail="Need at least 3 ingested events to run experiment")

    run = ExperimentRun(
        experiment_id=exp.id,
        configuration_id=cfg.id,
        status="running",
        software_version=settings.APP_VERSION,
        environment_meta={"python": platform.python_version(), "platform": platform.system()},
        started_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.flush()

    ev_dicts = [
        {
            "id": e.id,
            "timestamp": e.timestamp,
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "source_port": e.source_port,
            "destination_port": e.destination_port,
            "protocol": e.protocol,
            "severity": e.severity,
            "event_type": e.event_type,
            "normalized_fields": e.normalized_fields,
            "label": e.label,
        }
        for e in events
    ]
    output = execute_experiment_run(
        run_id=run.id,
        events=ev_dicts,
        baseline_mode=cfg.baseline_mode,
        ablation_flags=cfg.ablation_flags or {},
        random_seed=cfg.random_seed,
        train_split_ratio=cfg.train_split_ratio,
    )

    for m in output["metrics"]:
        db.add(
            ExperimentMetric(
                run_id=run.id,
                metric_name=m["name"],
                metric_value=m["value"],
                ci_lower=m.get("ci_lower"),
                ci_upper=m.get("ci_upper"),
                sample_size=m.get("sample_size", 0),
            )
        )
    db.add(
        ExperimentArtifact(
            run_id=run.id,
            artifact_type="json",
            file_path=output["artifact_path"],
            sha256_hash=output["artifact_sha256"],
        )
    )
    run.status = "completed"
    run.completed_at = datetime.now(timezone.utc)
    db.commit()

    return {"run_id": run.id, "experiment_id": exp.id, "status": run.status, "metrics": output["metrics"]}


@router.get("")
def list_experiments(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    exps = db.query(Experiment).order_by(Experiment.created_at.desc()).limit(50).all()
    items = []
    for e in exps:
        cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.experiment_id == e.id).first()
        runs = db.query(ExperimentRun).filter(ExperimentRun.experiment_id == e.id).order_by(ExperimentRun.started_at.desc()).all()
        items.append(
            {
                "id": e.id,
                "name": e.name,
                "research_question": e.research_question,
                "baseline_mode": cfg.baseline_mode if cfg else None,
                "ablation_flags": cfg.ablation_flags if cfg else {},
                "run_count": len(runs),
                "latest_status": runs[0].status if runs else "not_run",
                "created_at": e.created_at.isoformat(),
            }
        )
    return {"items": items}


@router.get("/compare")
def compare_experiments(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    runs = db.query(ExperimentRun).filter(ExperimentRun.status == "completed").order_by(ExperimentRun.completed_at.desc()).limit(25).all()
    comparison = []
    for r in runs:
        exp = db.query(Experiment).filter(Experiment.id == r.experiment_id).first()
        cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.id == r.configuration_id).first()
        metrics = {m.metric_name: m.metric_value for m in db.query(ExperimentMetric).filter(ExperimentMetric.run_id == r.id).all()}
        comparison.append(
            {
                "run_id": r.id,
                "experiment_name": exp.name if exp else "",
                "baseline_mode": cfg.baseline_mode if cfg else "",
                "ablation_flags": cfg.ablation_flags if cfg else {},
                "metrics": metrics,
            }
        )
    return {"comparison": comparison}


@router.get("/{experiment_id}")
def get_experiment(experiment_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    exp = db.query(Experiment).filter(Experiment.id == experiment_id).first()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found")
    cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.experiment_id == exp.id).first()
    runs = db.query(ExperimentRun).filter(ExperimentRun.experiment_id == exp.id).order_by(ExperimentRun.started_at.desc()).all()
    return {
        "id": exp.id,
        "name": exp.name,
        "description": exp.description,
        "research_question": exp.research_question,
        "hypothesis": exp.hypothesis,
        "configuration": {
            "baseline_mode": cfg.baseline_mode,
            "ablation_flags": cfg.ablation_flags,
            "dataset_id": cfg.dataset_id,
            "random_seed": cfg.random_seed,
            "train_split_ratio": cfg.train_split_ratio,
        }
        if cfg
        else None,
        "runs": [
            {
                "id": r.id,
                "status": r.status,
                "software_version": r.software_version,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            }
            for r in runs
        ],
    }


@router.get("/{experiment_id}/results")
def get_experiment_results(experiment_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    latest_run = (
        db.query(ExperimentRun)
        .filter(ExperimentRun.experiment_id == experiment_id)
        .order_by(ExperimentRun.started_at.desc())
        .first()
    )
    if not latest_run:
        raise HTTPException(status_code=404, detail="No runs found for experiment")
    metrics = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == latest_run.id).all()
    return {
        "run_id": latest_run.id,
        "status": latest_run.status,
        "metrics": [
            {
                "name": m.metric_name,
                "value": m.metric_value,
                "ci_lower": m.ci_lower,
                "ci_upper": m.ci_upper,
                "sample_size": m.sample_size,
            }
            for m in metrics
        ],
    }


@router.get("/{experiment_id}/export")
def export_experiment_csv(experiment_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    latest_run = (
        db.query(ExperimentRun)
        .filter(ExperimentRun.experiment_id == experiment_id)
        .order_by(ExperimentRun.started_at.desc())
        .first()
    )
    if not latest_run:
        raise HTTPException(status_code=404, detail="No runs found")
    metrics = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == latest_run.id).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["run_id", "metric_name", "metric_value", "ci_lower", "ci_upper", "sample_size"])
    for m in metrics:
        writer.writerow([latest_run.id, m.metric_name, m.metric_value, m.ci_lower, m.ci_upper, m.sample_size])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="experiment_{experiment_id}.csv"'},
    )
