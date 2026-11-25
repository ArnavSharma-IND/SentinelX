import hashlib
import os
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.config import settings
from app.database.session import get_db
from app.experiments.adapters import list_adapters
from app.ingestion.parsers import detect_format
from app.models.auth import User
from app.models.ingestion import Dataset, DatasetVersion, SecurityEvent, SourceFile
from app.services.audit import record_audit_log

router = APIRouter(prefix="/datasets", tags=["Datasets"])

ALLOWED_EXTENSIONS = {".csv", ".json", ".jsonl", ".ndjson", ".log", ".txt"}


@router.get("/adapters")
def get_dataset_adapters(_: User = Depends(get_current_user)) -> dict:
    return {"adapters": list_adapters()}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_dataset(
    request: Request,
    file: UploadFile = File(...),
    name: str = Form(...),
    description: Optional[str] = Form(default=None),
    is_synthetic: bool = Form(default=False),
    license_info: Optional[str] = Form(default=None),
    current_user: User = Depends(require_roles(["admin", "analyst", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    safe_name = os.path.basename(file.filename or "upload.log")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsupported file extension: {ext}")

    raw_bytes = await file.read()
    max_bytes = settings.MAX_UPLOAD_MB * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds max upload size")

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    text_preview = raw_bytes[:8192].decode("utf-8", errors="replace")
    fmt = detect_format(safe_name, text_preview)

    dataset = Dataset(
        name=name.strip(),
        description=description,
        source_format=fmt,
        is_synthetic=is_synthetic,
        license_info=license_info,
        created_by=current_user.id,
    )
    db.add(dataset)
    db.flush()

    upload_dir = Path(settings.STORAGE_DIR) / dataset.id
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest_path = upload_dir / safe_name
    dest_path.write_bytes(raw_bytes)

    src_file = SourceFile(
        dataset_id=dataset.id,
        filename=safe_name,
        storage_path=str(dest_path),
        size_bytes=len(raw_bytes),
        sha256_hash=sha256_hash,
        mime_type=file.content_type,
    )
    db.add(src_file)
    db.flush()

    version = DatasetVersion(
        dataset_id=dataset.id,
        version_tag="v1",
        record_count=0,
        sha256_digest=sha256_hash,
        metadata_json={"source_format": fmt, "filename": safe_name},
    )
    db.add(version)

    record_audit_log(
        db,
        user_id=current_user.id,
        action="dataset.upload",
        resource_type="dataset",
        resource_id=dataset.id,
        ip_address=request.client.host if request.client else None,
        details={"filename": safe_name, "sha256": sha256_hash, "format": fmt},
    )
    db.commit()
    return {
        "dataset_id": dataset.id,
        "source_file_id": src_file.id,
        "name": dataset.name,
        "source_format": fmt,
        "sha256_hash": sha256_hash,
        "size_bytes": len(raw_bytes),
        "is_synthetic": is_synthetic,
    }


@router.get("")
def list_datasets(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    datasets = db.query(Dataset).order_by(Dataset.created_at.desc()).all()
    items = []
    for ds in datasets:
        ev_count = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == ds.id).count()
        items.append(
            {
                "id": ds.id,
                "name": ds.name,
                "description": ds.description,
                "source_format": ds.source_format,
                "is_synthetic": ds.is_synthetic,
                "event_count": ev_count,
                "created_at": ds.created_at.isoformat(),
            }
        )
    return {"items": items, "total": len(items)}


@router.get("/{dataset_id}")
def get_dataset(dataset_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    files = db.query(SourceFile).filter(SourceFile.dataset_id == ds.id).all()
    ev_count = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == ds.id).count()
    return {
        "id": ds.id,
        "name": ds.name,
        "description": ds.description,
        "source_format": ds.source_format,
        "is_synthetic": ds.is_synthetic,
        "license_info": ds.license_info,
        "event_count": ev_count,
        "source_files": [
            {"id": f.id, "filename": f.filename, "size_bytes": f.size_bytes, "sha256_hash": f.sha256_hash}
            for f in files
        ],
        "created_at": ds.created_at.isoformat(),
    }


@router.delete("/{dataset_id}")
def delete_dataset(
    dataset_id: str,
    request: Request,
    current_user: User = Depends(require_roles(["admin", "researcher"])),
    db: Session = Depends(get_db),
) -> dict:
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    db.delete(ds)
    record_audit_log(
        db,
        user_id=current_user.id,
        action="dataset.delete",
        resource_type="dataset",
        resource_id=dataset_id,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"status": "deleted", "dataset_id": dataset_id}
