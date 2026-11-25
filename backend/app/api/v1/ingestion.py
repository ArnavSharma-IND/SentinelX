from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.database.session import get_db
from app.ingestion.parsers import parse_content
from app.models.auth import User
from app.models.ingestion import Dataset, DatasetVersion, EventField, IngestionJob, SecurityEvent, SourceFile
from app.models.provenance import ProvenanceRecord
from app.provenance.engine import classify_field_provenance
from app.services.audit import record_audit_log

router = APIRouter(prefix="/ingestion", tags=["Ingestion"])


class StartIngestionRequest(BaseModel):
    dataset_id: str
    source_file_id: str | None = None


@router.post("/start")
def start_ingestion(
    payload: StartIngestionRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    ds = db.query(Dataset).filter(Dataset.id == payload.dataset_id).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")

    q = db.query(SourceFile).filter(SourceFile.dataset_id == ds.id)
    if payload.source_file_id:
        q = q.filter(SourceFile.id == payload.source_file_id)
    src_file = q.order_by(SourceFile.uploaded_at.desc()).first()
    if not src_file:
        raise HTTPException(status_code=404, detail="Source file not found")

    job = IngestionJob(
        dataset_id=ds.id,
        source_file_id=src_file.id,
        status="running",
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    db.flush()

    content = Path(src_file.storage_path).read_text(encoding="utf-8", errors="replace")
    parsed = parse_content(content, ds.source_format)

    existing_hashes = {
        h[0]
        for h in db.query(SecurityEvent.integrity_hash)
        .filter(SecurityEvent.dataset_id == ds.id)
        .all()
    }

    processed = 0
    malformed = 0
    duplicates = 0
    errors: list[dict] = []

    for idx, rec in enumerate(parsed):
        ihash = rec.integrity_hash
        if ihash in existing_hashes:
            duplicates += 1
            continue
        existing_hashes.add(ihash)

        if rec.is_malformed:
            malformed += 1
            errors.append({"record_index": idx, "error": rec.parser_metadata.get("error", "Malformed record")})

        prov_summary: dict[str, str] = {}
        ev = SecurityEvent(
            dataset_id=ds.id,
            source_id=src_file.id,
            timestamp=rec.timestamp,
            event_type=rec.event_type,
            source_ip=rec.source_ip,
            destination_ip=rec.destination_ip,
            source_port=rec.source_port,
            destination_port=rec.destination_port,
            protocol=rec.protocol,
            severity=rec.severity,
            event_message=rec.event_message,
            raw_payload=rec.raw_payload,
            normalized_fields=rec.normalized_fields,
            parser_metadata=rec.parser_metadata,
            integrity_hash=ihash,
            is_malformed=rec.is_malformed,
            label=rec.label,
        )
        db.add(ev)
        db.flush()

        for fname, val in rec.normalized_fields.items():
            ef = EventField(
                event_id=ev.id,
                field_name=fname,
                raw_value=str(val) if val is not None else None,
                normalized_value=str(val) if val is not None else None,
                data_type=type(val).__name__,
            )
            db.add(ef)
            db.flush()

            decision = classify_field_provenance(fname, val, parser_name=ds.source_format)
            prov_summary[fname] = f"{decision.provenance_category}:{decision.channel_assignment}"
            db.add(
                ProvenanceRecord(
                    event_id=ev.id,
                    field_id=ef.id,
                    field_name=fname,
                    provenance_category=decision.provenance_category,
                    source_attribution=decision.source_attribution,
                    trust_level=decision.trust_level,
                    channel_assignment=decision.channel_assignment,
                    validation_status=decision.validation_status,
                    confidence=decision.confidence,
                    transformation_history=decision.transformation_history,
                )
            )
        ev.provenance_metadata = prov_summary
        processed += 1

    job.total_records = len(parsed)
    job.processed_records = processed
    job.malformed_records = malformed
    job.duplicate_records = duplicates
    job.error_summary = errors[:100]
    job.status = "completed"
    job.completed_at = datetime.now(timezone.utc)

    latest_ver = db.query(DatasetVersion).filter(DatasetVersion.dataset_id == ds.id).order_by(DatasetVersion.created_at.desc()).first()
    if latest_ver:
        latest_ver.record_count += processed

    record_audit_log(
        db,
        user_id=current_user.id,
        action="ingestion.complete",
        resource_type="ingestion_job",
        resource_id=job.id,
        ip_address=request.client.host if request.client else None,
        details={"processed": processed, "malformed": malformed, "duplicates": duplicates},
    )
    db.commit()

    return {
        "job_id": job.id,
        "dataset_id": ds.id,
        "status": job.status,
        "total_records": job.total_records,
        "processed_records": job.processed_records,
        "malformed_records": job.malformed_records,
        "duplicate_records": job.duplicate_records,
    }


@router.get("")
def list_ingestion_jobs(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    jobs = db.query(IngestionJob).order_by(IngestionJob.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": j.id,
                "dataset_id": j.dataset_id,
                "status": j.status,
                "total_records": j.total_records,
                "processed_records": j.processed_records,
                "malformed_records": j.malformed_records,
                "duplicate_records": j.duplicate_records,
                "created_at": j.created_at.isoformat(),
            }
            for j in jobs
        ]
    }


@router.get("/{job_id}")
def get_ingestion_job(job_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    job = db.query(IngestionJob).filter(IngestionJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    return {
        "id": job.id,
        "dataset_id": job.dataset_id,
        "source_file_id": job.source_file_id,
        "status": job.status,
        "total_records": job.total_records,
        "processed_records": job.processed_records,
        "malformed_records": job.malformed_records,
        "duplicate_records": job.duplicate_records,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


@router.get("/{job_id}/errors")
def get_ingestion_errors(job_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    job = db.query(IngestionJob).filter(IngestionJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    return {"job_id": job.id, "malformed_records": job.malformed_records, "errors": job.error_summary}
