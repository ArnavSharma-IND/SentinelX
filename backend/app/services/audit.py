import hashlib
import json
from typing import Any, Optional
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.auth import AuditLog


def compute_entry_hash(prev_hash: Optional[str], action: str, resource_type: str, resource_id: Optional[str], details: dict[str, Any]) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash or "GENESIS",
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_log(
    db: Session,
    *,
    user_id: Optional[str],
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> AuditLog:
    details = details or {}
    last_entry = db.query(AuditLog).order_by(desc(AuditLog.created_at)).first()
    prev_hash = last_entry.entry_hash if last_entry else None
    entry_hash = compute_entry_hash(prev_hash, action, resource_type, resource_id, details)
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details_json=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.flush()
    return entry
