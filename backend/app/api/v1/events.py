import hashlib
from pathlib import Path
import re
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.dual_channel.processor import process_dual_channel
from app.models.auth import User
from app.models.ingestion import DatasetVersion, SecurityEvent, SourceFile

SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

router = APIRouter(prefix="/events", tags=["Events"])


@router.get("")
def list_events(
    dataset_id: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    q = db.query(SecurityEvent)
    if dataset_id:
        q = q.filter(SecurityEvent.dataset_id == dataset_id)
    if severity:
        q = q.filter(SecurityEvent.severity == severity)
    if search:
        like = f"%{search}%"
        q = q.filter(
            or_(
                SecurityEvent.event_message.ilike(like),
                SecurityEvent.source_ip.ilike(like),
                SecurityEvent.event_type.ilike(like),
            )
        )
    total = q.count()
    items = q.order_by(SecurityEvent.created_at.desc()).offset(offset).limit(min(limit, 200)).all()
    return {
        "total": total,
        "items": [
            {
                "id": e.id,
                "dataset_id": e.dataset_id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "event_type": e.event_type,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "source_port": e.source_port,
                "destination_port": e.destination_port,
                "protocol": e.protocol,
                "severity": e.severity,
                "event_message": e.event_message,
                "integrity_hash": e.integrity_hash,
                "is_malformed": e.is_malformed,
                "label": e.label,
            }
            for e in items
        ],
    }


@router.get("/integrity/verify")
def verify_evidence_integrity(
    dataset_id: Optional[str] = None,
    limit: int = 100,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    q = db.query(SecurityEvent)
    if dataset_id:
        q = q.filter(SecurityEvent.dataset_id == dataset_id)
    events = q.order_by(SecurityEvent.created_at.desc()).limit(min(limit, 300)).all()

    event_results = []
    counts = {"verified": 0, "mismatch": 0, "malformed_hash": 0, "missing_hash": 0}
    for e in events:
        recomputed = hashlib.sha256((e.raw_payload or "").encode("utf-8", errors="replace")).hexdigest()
        stored = e.integrity_hash or ""
        if not stored.strip():
            v_status = "missing_hash"
        elif not SHA256_HEX_RE.match(stored):
            v_status = "malformed_hash"
        elif stored.lower() == recomputed:
            v_status = "verified"
        else:
            v_status = "mismatch"
        counts[v_status] += 1
        event_results.append(
            {
                "event_id": e.id,
                "dataset_id": e.dataset_id,
                "event_type": e.event_type,
                "stored_hash": stored,
                "recomputed_hash": recomputed,
                "verification_status": v_status,
                "is_malformed": e.is_malformed,
            }
        )

    sf_q = db.query(SourceFile)
    dv_q = db.query(DatasetVersion)
    if dataset_id:
        sf_q = sf_q.filter(SourceFile.dataset_id == dataset_id)
        dv_q = dv_q.filter(DatasetVersion.dataset_id == dataset_id)

    file_checks = []
    for sf in sf_q.all():
        p = Path(sf.storage_path)
        if not p.exists():
            f_status = "missing_file"
            recomputed_f = None
        else:
            recomputed_f = hashlib.sha256(p.read_bytes()).hexdigest()
            f_status = "verified" if recomputed_f == sf.sha256_hash else "mismatch"
        file_checks.append(
            {
                "source_file_id": sf.id,
                "dataset_id": sf.dataset_id,
                "filename": sf.filename,
                "stored_hash": sf.sha256_hash,
                "recomputed_hash": recomputed_f,
                "status": f_status,
            }
        )

    count_checks = []
    for dv in dv_q.all():
        actual_count = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == dv.dataset_id).count()
        count_checks.append(
            {
                "dataset_id": dv.dataset_id,
                "version_tag": dv.version_tag,
                "expected_count": dv.record_count,
                "actual_count": actual_count,
                "deletion_detected": actual_count < dv.record_count,
            }
        )

    return {
        "summary": {
            "total_checked": len(event_results),
            **counts,
            "any_deletion_detected": any(c["deletion_detected"] for c in count_checks),
            "trust_boundary_note": "SHA-256 recomputation detects raw_payload corruption or deletion against expected counts, but does not protect against an attacker with write access to both raw_payload and integrity_hash without an external trust anchor.",
        },
        "items": event_results,
        "source_file_checks": file_checks,
        "record_count_checks": count_checks,
    }


@router.get("/{event_id}")
def get_event(event_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    e = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Event not found")
    return {
        "id": e.id,
        "dataset_id": e.dataset_id,
        "source_id": e.source_id,
        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        "event_type": e.event_type,
        "source_ip": e.source_ip,
        "destination_ip": e.destination_ip,
        "source_port": e.source_port,
        "destination_port": e.destination_port,
        "protocol": e.protocol,
        "severity": e.severity,
        "event_message": e.event_message,
        "raw_payload": e.raw_payload,
        "normalized_fields": e.normalized_fields,
        "provenance_metadata": e.provenance_metadata,
        "parser_metadata": e.parser_metadata,
        "integrity_hash": e.integrity_hash,
        "is_malformed": e.is_malformed,
        "label": e.label,
    }


@router.get("/{event_id}/dual-channel")
def inspect_dual_channel(event_id: str, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    e = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Event not found")
    pkt = process_dual_channel(
        e.id,
        e.normalized_fields or {},
        parser_name=(e.parser_metadata or {}).get("parser", "generic"),
        allow_channel_b_excerpts=True,
    )
    return {
        "event_id": e.id,
        "channel_a": {
            "structured_features": pkt.channel_a.structured_features,
            "provenance": {
                k: {
                    "category": v.provenance_category,
                    "trust_level": v.trust_level,
                    "source": v.source_attribution,
                }
                for k, v in pkt.channel_a.provenance_map.items()
            },
        },
        "channel_b": {
            "untrusted_fields": pkt.channel_b.untrusted_fields,
            "injection_indicators": pkt.channel_b.injection_indicators,
            "contamination_score": pkt.channel_b.contamination_score,
            "safe_evidence_refs": pkt.channel_b.safe_evidence_refs,
        },
        "controlled_flow": pkt.crossed_metadata,
        "blocked_fields": pkt.blocked_fields,
    }
