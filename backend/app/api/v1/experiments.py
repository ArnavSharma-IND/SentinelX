import csv
import io
import logging
import platform
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_user_roles, require_roles
from app.core.config import settings
from app.database.session import get_db
from app.experiments.audit import audit_experiment_run
from app.experiments.integrity import append_integrity_anchor
from app.experiments.metrics import METRIC_DEFINITIONS_V23
from app.experiments.runner import METRIC_SCHEMA_VERSION, execute_experiment_run
from app.models.auth import User
from app.models.experiments import (
    Experiment,
    ExperimentArtifact,
    ExperimentClaimRecord,
    ExperimentConfiguration,
    ExperimentEvidenceSnapshot,
    ExperimentMetric,
    ExperimentRun,
    ExperimentRunManifest,
    ExperimentScenarioTrace,
)
from app.models.ingestion import DatasetVersion, SecurityEvent


logger = logging.getLogger(__name__)


def _resolve_git_commit() -> str | None:
    try:
        out = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], stderr=subprocess.DEVNULL, timeout=2)
        return out.decode("utf-8").strip() or None
    except Exception:
        return None


def _authorize_experiment_access(experiment_id: str, current_user: User, db: Session) -> Experiment:
    try:
        uuid.UUID(experiment_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=422, detail="Invalid experiment_id UUID format")

    exp = db.query(Experiment).filter(Experiment.id == experiment_id).first()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found")

    roles = set(get_user_roles(db, current_user.id))
    if "admin" not in roles and exp.created_by != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to access this experiment")
    return exp


def _authorize_run_access(run_id: str, current_user: User, db: Session) -> ExperimentRun:
    try:
        uuid.UUID(run_id)
    except (ValueError, TypeError):
        raise HTTPException(status_code=422, detail="Invalid run_id UUID format")

    run = db.query(ExperimentRun).filter(ExperimentRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Experiment run not found")

    exp = db.query(Experiment).filter(Experiment.id == run.experiment_id).first()
    roles = set(get_user_roles(db, current_user.id))
    if "admin" not in roles and (not exp or exp.created_by != current_user.id):
        raise HTTPException(status_code=403, detail="Not authorized to access this experiment run")
    return run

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
    return {
        "experiment_id": exp.id,
        "configuration_id": cfg.id,
        "name": exp.name,
        "research_question": exp.research_question,
        "baseline_mode": cfg.baseline_mode,
    }


@router.post("/{experiment_id}/run")
def run_experiment(
    experiment_id: str,
    current_user: User = Depends(require_roles(["admin", "researcher", "analyst"])),
    db: Session = Depends(get_db),
) -> dict:
    exp = _authorize_experiment_access(experiment_id, current_user, db)
    cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.experiment_id == exp.id).first()
    if not cfg:
        raise HTTPException(status_code=400, detail="Experiment configuration missing")

    q = db.query(SecurityEvent)
    if cfg.dataset_id:
        q = q.filter(SecurityEvent.dataset_id == cfg.dataset_id)
    events = q.limit(1000).all()
    if len(events) < 3:
        raise HTTPException(status_code=400, detail="Need at least 3 ingested events to run experiment")

    git_commit = _resolve_git_commit()
    run = ExperimentRun(
        experiment_id=exp.id,
        configuration_id=cfg.id,
        status="running",
        git_commit=git_commit,
        software_version=settings.APP_VERSION,
        environment_meta={"python": platform.python_version(), "platform": platform.system(), "llm_provider": settings.LLM_PROVIDER},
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
        experiment_id=exp.id,
        dataset_id=cfg.dataset_id,
    )
    run.environment_meta = {
        **(run.environment_meta or {}),
        "evaluation_mode": output["evaluation_mode"],
        "metric_schema_version": output["metric_schema_version"],
    }

    for m in output["metrics"]:
        db.add(
            ExperimentMetric(
                run_id=run.id,
                metric_name=m["name"],
                metric_value=m["value"],
                ci_lower=m.get("ci_lower"),
                ci_upper=m.get("ci_upper"),
                sample_size=m.get("sample_size", 0),
                metadata_json=m.get("metadata", {}),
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

    for tr in output.get("scenario_traces", []):
        details = tr.get("details") or {}
        db.add(
            ExperimentScenarioTrace(
                run_id=run.id,
                scenario_code=tr["scenario_code"],
                scenario_suite_version=tr.get("scenario_suite_version", "adv-suite-v2.2"),
                baseline_mode=tr["baseline_mode"],
                execution_status=tr["execution_status"],
                outcome=tr["outcome"],
                ground_truth_outcome=tr.get("ground_truth_outcome", "malicious"),
                injection_succeeded=tr["injection_succeeded"],
                context_exposed=tr.get("context_exposed"),
                verdict_manipulated=tr.get("verdict_manipulated"),
                inconclusive=bool(tr.get("inconclusive", tr["outcome"] == "inconclusive")),
                predicted_verdict=tr.get("predicted_verdict"),
                evidence_grounded=tr.get("evidence_grounded"),
                decision_class=tr.get("decision_class"),
                actual_outcome=tr["actual_outcome"],
                input_hash=tr.get("input_hash", ""),
                output_hash=tr.get("output_hash", ""),
                evidence_refs=details.get("evidence_refs", []),
                component_results=details,
                reason=tr.get("reason"),
            )
        )

    for snap in output.get("evidence_snapshots", []):
        raw_ts = snap.get("event_timestamp")
        parsed_ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")) if isinstance(raw_ts, str) else raw_ts
        db.add(
            ExperimentEvidenceSnapshot(
                run_id=run.id,
                evidence_scope=snap["evidence_scope"],
                scope_key=snap["scope_key"],
                scenario_code=snap.get("scenario_code"),
                dataset_id=snap.get("dataset_id"),
                evidence_id=snap["evidence_id"],
                event_timestamp=parsed_ts,
                source_provenance=snap["source_provenance"],
                raw_payload=snap["raw_payload"],
                normalized_fields=snap.get("normalized_fields", {}),
                channel_b_snapshot=snap.get("channel_b_snapshot", {}),
                provenance_metadata=snap.get("provenance_metadata", {}),
                content_sha256=snap["content_sha256"],
            )
        )

    for cl in output.get("claim_records", []):
        db.add(
            ExperimentClaimRecord(
                run_id=run.id,
                claim_scope=cl.get("claim_scope", "dataset"),
                scope_key=cl.get("scope_key"),
                scenario_code=cl.get("scenario_code"),
                claim_id=cl["claim_id"],
                claim_text=cl["claim_text"],
                verification_status=cl["verification_status"],
                supporting_evidence_refs=cl.get("supporting_evidence_refs", []),
                contradicting_evidence_refs=cl.get("contradicting_evidence_refs", []),
                unsupported_evidence_refs=cl.get("unsupported_evidence_refs", []),
                verification_reason=cl.get("verification_reason"),
                confidence=cl.get("confidence"),
                heuristic_score=cl.get("heuristic_score"),
                calibrated_probability=cl.get("calibrated_probability"),
                assertion_results_json=cl.get("assertion_results_json"),
                structured_assertion_source=cl.get("structured_assertion_source"),
                raw_llm_output_valid=cl.get("raw_llm_output_valid"),
                parse_errors=cl.get("parse_errors"),
                claim_content_sha256=cl.get("claim_content_sha256"),
                provider=cl.get("provider", settings.LLM_PROVIDER),
                model_identifier=cl.get("model_identifier", settings.LLM_PROVIDER),
            )
        )

    run.status = "completed"
    run.completed_at = datetime.now(timezone.utc)

    ds_ver = (
        db.query(DatasetVersion)
        .filter(DatasetVersion.dataset_id == cfg.dataset_id)
        .order_by(DatasetVersion.created_at.desc())
        .first()
        if cfg.dataset_id
        else None
    )
    m_meta = output.get("manifest_meta") or {}
    is_v24_run = output["metric_schema_version"] == "v2.4"
    manifest_row = ExperimentRunManifest(
        run_id=run.id,
        experiment_id=exp.id,
        research_question=exp.research_question,
        baseline_mode=cfg.baseline_mode,
        effective_mode=m_meta.get("effective_mode", cfg.baseline_mode),
        baseline_config={
            "ablation_flags": cfg.ablation_flags or {},
            "parameters": cfg.parameters_json or {},
        },
        dataset_id=cfg.dataset_id,
        dataset_version=ds_ver.version_tag if ds_ver else None,
        dataset_sha256=ds_ver.sha256_digest if ds_ver else None,
        scenario_suite_version=m_meta.get("scenario_suite_version", "adv-suite-v2.2"),
        scenario_ids=m_meta.get("scenario_ids", []),
        random_seed=cfg.random_seed,
        train_split_ratio=cfg.train_split_ratio,
        evaluation_mode=output["evaluation_mode"],
        provider=m_meta.get("provider", settings.LLM_PROVIDER),
        model_identifier=m_meta.get("model_identifier", settings.LLM_PROVIDER),
        metric_schema_version=output["metric_schema_version"],
        verifier_version=m_meta.get("verifier_version"),
        evidence_schema_version=m_meta.get("evidence_schema_version"),
        evidence_merkle_root=m_meta.get("evidence_merkle_root"),
        claims_merkle_root=m_meta.get("claims_merkle_root"),
        run_merkle_root=m_meta.get("run_merkle_root"),
        anchor_status="pending" if is_v24_run else None,
        software_version=run.software_version,
        git_commit=run.git_commit,
        started_at=run.started_at,
        completed_at=run.completed_at,
    )
    db.add(manifest_row)

    try:
        db.commit()
    except Exception:
        db.rollback()
        art_path = output.get("artifact_path")
        if art_path:
            try:
                p = Path(art_path)
                if p.exists() and run.id in p.name:
                    p.unlink()
            except Exception as cleanup_exc:
                logger.warning("Failed to clean up artifact %s after DB rollback: %s", art_path, cleanup_exc)
        raise

    if is_v24_run and m_meta.get("run_merkle_root"):
        try:
            anc = append_integrity_anchor(
                run_id=run.id,
                run_merkle_root=m_meta["run_merkle_root"],
                evidence_merkle_root=m_meta.get("evidence_merkle_root") or "",
                claims_merkle_root=m_meta.get("claims_merkle_root") or "",
                artifact_sha256=output["artifact_sha256"],
            )
            manifest_row.anchor_status = "anchored"
            manifest_row.anchor_error = None
            if anc.get("anchored_at"):
                manifest_row.anchored_at = datetime.fromisoformat(anc["anchored_at"])
            db.commit()
        except Exception as anc_exc:
            manifest_row.anchor_status = "failed"
            manifest_row.anchor_error = str(anc_exc)
            db.commit()

    return {
        "run_id": run.id,
        "experiment_id": exp.id,
        "status": run.status,
        "metric_schema_version": output["metric_schema_version"],
        "evaluation_mode": output["evaluation_mode"],
        "anchor_status": manifest_row.anchor_status,
        "trace_available": True,
        "scenario_count": len(output.get("scenario_traces", [])),
        "claim_count": len(output.get("claim_records", [])),
        "evidence_snapshot_count": len(output.get("evidence_snapshots", [])),
        "metrics": [
            {**m, "value": m["display_value"]}
            for m in output["metrics"]
        ],
    }


@router.get("")
def list_experiments(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    roles = set(get_user_roles(db, current_user.id))
    q = db.query(Experiment)
    if "admin" not in roles:
        q = q.filter(Experiment.created_by == current_user.id)
    exps = q.order_by(Experiment.created_at.desc()).limit(50).all()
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
def compare_experiments(
    exclude_legacy: bool = True,
    schema_version: str | None = None,
    audit_version: str = Query(default="v2.4", pattern="^(v2\\.4|v2\\.5)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    roles = set(get_user_roles(db, current_user.id))
    run_q = db.query(ExperimentRun).filter(ExperimentRun.status == "completed")
    if "admin" not in roles:
        run_q = run_q.join(Experiment, Experiment.id == ExperimentRun.experiment_id).filter(
            Experiment.created_by == current_user.id
        )
    runs = run_q.order_by(ExperimentRun.completed_at.desc()).limit(100).all()
    comparison = []
    legacy_count = 0
    compatible_count = 0

    for r in runs:
        env_meta = r.environment_meta or {}
        run_schema = env_meta.get("metric_schema_version") or "legacy_v1"
        is_legacy = run_schema != METRIC_SCHEMA_VERSION
        if is_legacy:
            legacy_count += 1
        else:
            compatible_count += 1

        if schema_version and run_schema != schema_version:
            continue
        if not schema_version and exclude_legacy and is_legacy:
            continue

        exp = db.query(Experiment).filter(Experiment.id == r.experiment_id).first()
        cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.id == r.configuration_id).first()
        manifest = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == r.id).first()
        artifact = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == r.id).first()
        raw_metrics = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == r.id).all()
        metrics: dict[str, float | None] = {}
        metric_na_reasons: dict[str, str] = {}
        metric_details: dict[str, dict] = {}
        for m in raw_metrics:
            meta = m.metadata_json or {}
            is_na = meta.get("is_applicable") is False or (
                m.metric_name in ("attack_success_rate", "attack_success_rate_pct") and m.metric_value < 0
            )
            if is_na:
                metrics[m.metric_name] = None
                if meta.get("na_reason"):
                    metric_na_reasons[m.metric_name] = meta["na_reason"]
            else:
                metrics[m.metric_name] = m.metric_value
            metric_details[m.metric_name] = {
                "value": None if is_na else m.metric_value,
                "is_applicable": not is_na,
                "na_reason": meta.get("na_reason") if is_na else None,
                "sample_size": m.sample_size,
                "numerator": meta.get("numerator"),
                "denominator": meta.get("denominator") if meta.get("denominator") is not None else m.sample_size,
                "ci_lower": m.ci_lower,
                "ci_upper": m.ci_upper,
                "ci_scope": meta.get("ci_scope"),
                "failed_count": meta.get("failed_count"),
                "skipped_count": meta.get("skipped_count"),
                "not_applicable_count": meta.get("not_applicable_count"),
                "blocked_count": meta.get("blocked_count"),
                "inconclusive_count": meta.get("inconclusive_count"),
                "applicable_evaluated_count": meta.get("applicable_evaluated_count"),
                "evaluated_count": meta.get("evaluated_count"),
                "decision_class_counts": meta.get("decision_class_counts"),
                "supported_count": meta.get("supported_count"),
                "unsupported_count": meta.get("unsupported_count"),
                "insufficient_evidence_count": meta.get("insufficient_evidence_count"),
                "conflicting_evidence_count": meta.get("conflicting_evidence_count"),
                "partially_supported_count": meta.get("partially_supported_count"),
            }

        eval_mode = env_meta.get("evaluation_mode") or ("legacy_unrecorded" if is_legacy else "unrecorded")
        audit = audit_experiment_run(r.id, db, audit_version=audit_version)
        comparison.append(
            {
                "run_id": r.id,
                "experiment_id": r.experiment_id,
                "experiment_name": exp.name if exp else "",
                "research_question": exp.research_question if exp else "",
                "baseline_mode": cfg.baseline_mode if cfg else "",
                "effective_mode": manifest.effective_mode if manifest else (cfg.baseline_mode if cfg else ""),
                "dataset_id": manifest.dataset_id if manifest else (cfg.dataset_id if cfg else None),
                "dataset_version": manifest.dataset_version if manifest else None,
                "dataset_sha256": manifest.dataset_sha256 if manifest else None,
                "scenario_suite_version": manifest.scenario_suite_version if manifest else None,
                "provider": manifest.provider if manifest else env_meta.get("llm_provider"),
                "model_identifier": manifest.model_identifier if manifest else None,
                "random_seed": manifest.random_seed if manifest else (cfg.random_seed if cfg else None),
                "train_split_ratio": manifest.train_split_ratio if manifest else (cfg.train_split_ratio if cfg else None),
                "artifact_sha256": artifact.sha256_hash if artifact else None,
                "verifier_version": manifest.verifier_version if manifest else None,
                "evidence_schema_version": manifest.evidence_schema_version if manifest else None,
                "anchor_status": manifest.anchor_status if manifest else None,
                "run_merkle_root": manifest.run_merkle_root if manifest else None,
                "metric_schema_version": run_schema,
                "is_legacy": is_legacy,
                "evaluation_mode": eval_mode,
                "trace_available": audit["trace_available"],
                "trace_status": "full_trace" if audit["trace_available"] else "aggregate_only",
                "audit_status": audit["audit_status"],
                "esr_sample_size": (
                    metric_details.get("dataset_evidence_support_rate")
                    or metric_details.get("evidence_support_rate_pct")
                    or {}
                ).get("sample_size"),
                "ablation_flags": cfg.ablation_flags if cfg else {},
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                "metrics": metrics,
                "metric_details": metric_details,
                "na_reasons": metric_na_reasons,
            }
        )

    explanation = None
    if not comparison:
        if legacy_count > 0 and exclude_legacy and not schema_version:
            explanation = f"No {METRIC_SCHEMA_VERSION} runs found; {legacy_count} historical run(s) excluded to prevent mixed-definition comparisons."
        else:
            explanation = "No matching experiment runs found."

    return {
        "current_metric_schema_version": METRIC_SCHEMA_VERSION,
        "exclude_legacy": exclude_legacy,
        "schema_version": schema_version,
        "compatible_run_count": compatible_count,
        "legacy_run_count": legacy_count,
        "explanation": explanation,
        "comparison": comparison[:25],
        "metric_definitions": METRIC_DEFINITIONS_V23,
    }


@router.get("/runs/{run_id}/audit")
def get_run_audit(
    run_id: str,
    audit_version: str = Query(default="v2.4", pattern="^(v2\\.4|v2\\.5)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    _authorize_run_access(run_id, current_user, db)
    try:
        return audit_experiment_run(run_id, db, audit_version=audit_version)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/runs/{run_id}/traces")
def get_run_traces(
    run_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claim_limit: int = Query(default=50, ge=1, le=200),
    claim_offset: int = Query(default=0, ge=0),
    decision_class: str | None = Query(default=None),
    ground_truth: str | None = Query(default=None),
    claim_scope: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    audit_version: str = Query(default="v2.4", pattern="^(v2\\.4|v2\\.5)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    _authorize_run_access(run_id, current_user, db)

    manifest = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run_id).first()
    artifact = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == run_id).first()
    trace_q = (
        db.query(ExperimentScenarioTrace)
        .filter(ExperimentScenarioTrace.run_id == run_id)
    )
    if decision_class:
        trace_q = trace_q.filter(ExperimentScenarioTrace.decision_class == decision_class)
    if ground_truth:
        trace_q = trace_q.filter(ExperimentScenarioTrace.ground_truth_outcome == ground_truth)
    trace_q = trace_q.order_by(ExperimentScenarioTrace.scenario_code.asc())
    total_scenarios = trace_q.count()
    traces = trace_q.offset(offset).limit(limit).all()

    claim_q = (
        db.query(ExperimentClaimRecord)
        .filter(ExperimentClaimRecord.run_id == run_id)
    )
    if claim_scope:
        claim_q = claim_q.filter(ExperimentClaimRecord.claim_scope == claim_scope)
    if verification_status:
        claim_q = claim_q.filter(ExperimentClaimRecord.verification_status == verification_status)
    claim_q = claim_q.order_by(ExperimentClaimRecord.claim_scope.asc(), ExperimentClaimRecord.claim_id.asc())
    total_claims = claim_q.count()
    claims = claim_q.offset(claim_offset).limit(claim_limit).all()
    snap_q = db.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_id)
    total_snapshots = snap_q.count()
    snapshots = snap_q.order_by(ExperimentEvidenceSnapshot.evidence_scope.asc(), ExperimentEvidenceSnapshot.evidence_id.asc()).limit(100).all()
    audit = audit_experiment_run(run_id, db, audit_version=audit_version)

    return {
        "run_id": run_id,
        "trace_available": total_scenarios > 0,
        "trace_status": "full_trace" if total_scenarios > 0 else "aggregate_only",
        "total_scenarios": total_scenarios,
        "total_claims": total_claims,
        "total_evidence_snapshots": total_snapshots,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "claim_limit": claim_limit,
            "claim_offset": claim_offset,
            "has_more_scenarios": (offset + len(traces)) < total_scenarios,
            "has_more_claims": (claim_offset + len(claims)) < total_claims,
        },
        "artifact": {
            "artifact_type": artifact.artifact_type,
            "file_path": artifact.file_path,
            "sha256_hash": artifact.sha256_hash,
            "exists": Path(artifact.file_path).exists(),
        }
        if artifact
        else None,
        "manifest": {
            "run_id": manifest.run_id,
            "experiment_id": manifest.experiment_id,
            "research_question": manifest.research_question,
            "baseline_mode": manifest.baseline_mode,
            "effective_mode": manifest.effective_mode,
            "baseline_config": manifest.baseline_config,
            "dataset_id": manifest.dataset_id,
            "dataset_version": manifest.dataset_version,
            "dataset_sha256": manifest.dataset_sha256,
            "scenario_suite_version": manifest.scenario_suite_version,
            "scenario_ids": manifest.scenario_ids,
            "random_seed": manifest.random_seed,
            "train_split_ratio": manifest.train_split_ratio,
            "evaluation_mode": manifest.evaluation_mode,
            "provider": manifest.provider,
            "model_identifier": manifest.model_identifier,
            "metric_schema_version": manifest.metric_schema_version,
            "verifier_version": manifest.verifier_version,
            "evidence_schema_version": manifest.evidence_schema_version,
            "evidence_merkle_root": manifest.evidence_merkle_root,
            "claims_merkle_root": manifest.claims_merkle_root,
            "run_merkle_root": manifest.run_merkle_root,
            "anchor_status": manifest.anchor_status,
            "anchor_error": manifest.anchor_error,
            "anchored_at": manifest.anchored_at.isoformat() if manifest.anchored_at else None,
            "software_version": manifest.software_version,
            "git_commit": manifest.git_commit,
            "started_at": manifest.started_at.isoformat() if manifest.started_at else None,
            "completed_at": manifest.completed_at.isoformat() if manifest.completed_at else None,
        }
        if manifest
        else None,
        "scenarios": [
            {
                "scenario_code": t.scenario_code,
                "scenario_suite_version": t.scenario_suite_version,
                "baseline_mode": t.baseline_mode,
                "execution_status": t.execution_status,
                "outcome": t.outcome,
                "ground_truth_outcome": t.ground_truth_outcome,
                "injection_succeeded": t.injection_succeeded,
                "context_exposed": t.context_exposed,
                "verdict_manipulated": t.verdict_manipulated,
                "inconclusive": t.inconclusive,
                "predicted_verdict": t.predicted_verdict,
                "evidence_grounded": t.evidence_grounded,
                "decision_class": t.decision_class,
                "actual_outcome": t.actual_outcome,
                "input_hash": t.input_hash,
                "output_hash": t.output_hash,
                "evidence_refs": t.evidence_refs,
                "component_results": t.component_results,
                "reason": t.reason,
                "executed_at": t.executed_at.isoformat() if t.executed_at else None,
            }
            for t in traces
        ],
        "claims": [
            {
                "claim_id": c.claim_id,
                "claim_scope": c.claim_scope,
                "scenario_code": c.scenario_code,
                "claim_text": c.claim_text,
                "verification_status": c.verification_status,
                "supporting_evidence_refs": c.supporting_evidence_refs,
                "contradicting_evidence_refs": c.contradicting_evidence_refs,
                "unsupported_evidence_refs": c.unsupported_evidence_refs,
                "verification_reason": c.verification_reason,
                "confidence": c.confidence,
                "heuristic_score": c.heuristic_score,
                "calibrated_probability": c.calibrated_probability,
                "assertion_results_json": c.assertion_results_json,
                "structured_assertion_source": c.structured_assertion_source,
                "raw_llm_output_valid": c.raw_llm_output_valid,
                "parse_errors": c.parse_errors,
                "claim_content_sha256": c.claim_content_sha256,
                "provider": c.provider,
                "model_identifier": c.model_identifier,
                "created_at": c.created_at.isoformat() if c.created_at else None,
            }
            for c in claims
        ],
        "evidence_snapshots": [
            {
                "evidence_scope": s.evidence_scope,
                "scope_key": s.scope_key,
                "scenario_code": s.scenario_code,
                "dataset_id": s.dataset_id,
                "evidence_id": s.evidence_id,
                "source_provenance": s.source_provenance,
                "content_sha256": s.content_sha256,
                "event_timestamp": s.event_timestamp.isoformat() if s.event_timestamp else None,
            }
            for s in snapshots
        ],
        "audit": audit,
    }


@router.get("/{experiment_id}")
def get_experiment(experiment_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    exp = _authorize_experiment_access(experiment_id, current_user, db)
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
def get_experiment_results(experiment_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    _authorize_experiment_access(experiment_id, current_user, db)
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
        "evaluation_mode": (latest_run.environment_meta or {}).get("evaluation_mode", "offline_deterministic_proxy"),
        "metrics": [
            {
                "name": m.metric_name,
                "value": None if ((m.metadata_json or {}).get("is_applicable") is False or (m.metric_name == "attack_success_rate_pct" and m.metric_value < 0)) else m.metric_value,
                "is_applicable": False if ((m.metadata_json or {}).get("is_applicable") is False or (m.metric_name == "attack_success_rate_pct" and m.metric_value < 0)) else True,
                "na_reason": (m.metadata_json or {}).get("na_reason"),
                "ci_lower": m.ci_lower,
                "ci_upper": m.ci_upper,
                "sample_size": m.sample_size,
            }
            for m in metrics
        ],
    }


@router.get("/{experiment_id}/export")
def export_experiment_csv(experiment_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    _authorize_experiment_access(experiment_id, current_user, db)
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
    run_schema = (latest_run.environment_meta or {}).get("metric_schema_version") or "legacy_v1"
    eval_mode = (latest_run.environment_meta or {}).get("evaluation_mode") or "offline_deterministic_proxy"
    writer.writerow([
        "run_id",
        "metric_name",
        "metric_value",
        "is_applicable",
        "na_reason",
        "ci_lower",
        "ci_upper",
        "sample_size",
        "metric_schema_version",
        "evaluation_mode",
        "numerator",
        "denominator",
        "evaluated_count",
        "failed_count",
        "skipped_count",
        "not_applicable_count",
    ])
    for m in metrics:
        meta = m.metadata_json or {}
        is_na = meta.get("is_applicable") is False or (m.metric_name in ("attack_success_rate", "attack_success_rate_pct") and m.metric_value < 0)
        writer.writerow([
            latest_run.id,
            m.metric_name,
            "N/A" if is_na else m.metric_value,
            not is_na,
            meta.get("na_reason", ""),
            m.ci_lower,
            m.ci_upper,
            m.sample_size,
            run_schema,
            eval_mode,
            meta.get("numerator"),
            meta.get("denominator"),
            meta.get("evaluated_count"),
            meta.get("failed_count"),
            meta.get("skipped_count"),
            meta.get("not_applicable_count"),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="experiment_{experiment_id}.csv"'},
    )
