import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.core.config import settings


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _norm_ts(ts: Any) -> Optional[str]:
    if ts is None:
        return None
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    if isinstance(ts, str):
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            dt = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            return ts
    return str(ts)


def compute_evidence_snapshot_sha256(
    *,
    run_id: str,
    scenario_code: Optional[str],
    dataset_id: Optional[str],
    evidence_scope: str,
    evidence_id: str,
    event_timestamp: Any,
    source_provenance: str,
    raw_payload: str,
    normalized_fields: dict[str, Any],
    channel_b_snapshot: dict[str, Any],
    provenance_metadata: dict[str, Any],
) -> str:
    payload = {
        "run_id": run_id,
        "scenario_code": scenario_code,
        "dataset_id": dataset_id,
        "evidence_scope": evidence_scope,
        "evidence_id": evidence_id,
        "event_timestamp": _norm_ts(event_timestamp),
        "source_provenance": source_provenance,
        "raw_payload": raw_payload,
        "normalized_fields": normalized_fields or {},
        "channel_b_snapshot": channel_b_snapshot or {},
        "provenance_metadata": provenance_metadata or {},
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_claim_content_sha256(
    *,
    run_id: str,
    claim_scope: str,
    scope_key: str,
    scenario_code: Optional[str],
    claim_id: str,
    claim_text: str,
    supporting_evidence_refs: list[str],
    structured_assertion_source: str,
    model_identifier: str,
) -> str:
    payload = {
        "run_id": run_id,
        "claim_scope": claim_scope,
        "scope_key": scope_key,
        "scenario_code": scenario_code,
        "claim_id": claim_id,
        "claim_text": claim_text,
        "supporting_evidence_refs": list(supporting_evidence_refs or []),
        "structured_assertion_source": structured_assertion_source,
        "model_identifier": model_identifier,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_manifest_sha256(
    *,
    run_id: str,
    experiment_id: str,
    baseline_mode: str,
    effective_mode: str,
    scenario_suite_version: str,
    metric_schema_version: str,
    verifier_version: str,
    evidence_schema_version: str,
    random_seed: int,
    train_split_ratio: float,
    evaluation_mode: str,
    scenario_ids: list[str],
) -> str:
    payload = {
        "run_id": run_id,
        "experiment_id": experiment_id,
        "baseline_mode": baseline_mode,
        "effective_mode": effective_mode,
        "scenario_suite_version": scenario_suite_version,
        "metric_schema_version": metric_schema_version,
        "verifier_version": verifier_version,
        "evidence_schema_version": evidence_schema_version,
        "random_seed": random_seed,
        "train_split_ratio": train_split_ratio,
        "evaluation_mode": evaluation_mode,
        "scenario_ids": list(scenario_ids or []),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_merkle_root(leaves: list[str]) -> str:
    """
    Deterministic binary SHA-256 Merkle tree over lexicographically sorted leaf hashes.
    Empty tree -> sha256(b"EMPTY"). Odd leaf count duplicates the last node per level.
    """
    if not leaves:
        return hashlib.sha256(b"EMPTY").hexdigest()
    nodes = sorted(leaves)
    while len(nodes) > 1:
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        next_level: list[str] = []
        for idx in range(0, len(nodes), 2):
            combined = f"{nodes[idx]}:{nodes[idx + 1]}".encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        nodes = next_level
    return nodes[0]


def compute_run_merkle_root(evidence_root: str, claims_root: str, manifest_sha256: str) -> str:
    return hashlib.sha256(f"{evidence_root}:{claims_root}:{manifest_sha256}".encode("utf-8")).hexdigest()


def _get_hmac_key() -> bytes:
    raw = os.environ.get("SENTINELX_INTEGRITY_HMAC_KEY") or settings.SENTINELX_INTEGRITY_HMAC_KEY
    return raw.encode("utf-8")


def _compute_anchor_hmac(body_without_hmac: dict[str, Any]) -> str:
    return hmac.new(_get_hmac_key(), canonical_json(body_without_hmac).encode("utf-8"), hashlib.sha256).hexdigest()


def _read_anchor_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def append_integrity_anchor(
    *,
    run_id: str,
    run_merkle_root: str,
    evidence_merkle_root: str,
    claims_merkle_root: str,
    artifact_sha256: str,
    record_type: str = "run_anchor",
    reason: Optional[str] = None,
    anchor_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Idempotently append an HMAC-signed, hash-chained integrity anchor outside the DB.
    """
    path = anchor_path or Path(settings.INTEGRITY_ANCHOR_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_lines = _read_anchor_lines(path)

    for ln in existing_lines:
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if rec.get("record_type") == record_type and rec.get("run_id") == run_id:
            if (
                record_type == "run_anchor"
                and rec.get("run_merkle_root") == run_merkle_root
                and rec.get("evidence_merkle_root") == evidence_merkle_root
                and rec.get("claims_merkle_root") == claims_merkle_root
                and rec.get("artifact_sha256") == artifact_sha256
            ):
                return {"status": "anchored", "already_present": True, "anchored_at": rec.get("created_at_utc")}
            if record_type == "run_anchor":
                raise ValueError(f"Conflicting anchor already exists for run '{run_id}'")

    prev_hash = hashlib.sha256(existing_lines[-1].encode("utf-8")).hexdigest() if existing_lines else "GENESIS"
    now_iso = datetime.now(timezone.utc).isoformat()
    body: dict[str, Any] = {
        "record_type": record_type,
        "run_id": run_id,
        "run_merkle_root": run_merkle_root,
        "evidence_merkle_root": evidence_merkle_root,
        "claims_merkle_root": claims_merkle_root,
        "artifact_sha256": artifact_sha256,
        "prev_anchor_sha256": prev_hash,
        "created_at_utc": now_iso,
    }
    if reason is not None:
        body["reason"] = reason
    body["anchor_hmac"] = _compute_anchor_hmac(body)
    line = canonical_json(body) + "\n"

    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())

    return {"status": "anchored", "already_present": False, "anchored_at": now_iso}


def verify_external_anchor(
    *,
    run_id: str,
    expected_run_merkle_root: str,
    expected_evidence_root: str,
    expected_claims_root: str,
    expected_artifact_sha256: str,
    anchor_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Independently verify the full external anchor hash chain, HMAC signatures,
    and run-specific Merkle root & artifact SHA-256 bindings.
    """
    path = anchor_path or Path(settings.INTEGRITY_ANCHOR_PATH)
    lines = _read_anchor_lines(path)
    if not lines:
        return {"valid": False, "reason": "anchor_ledger_missing_or_empty", "anchored_at": None}

    expected_prev = "GENESIS"
    matched_rec: Optional[dict[str, Any]] = None
    for idx, ln in enumerate(lines, start=1):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            return {"valid": False, "reason": f"anchor_corrupt_json_line_{idx}", "anchored_at": None}

        if rec.get("prev_anchor_sha256") != expected_prev:
            return {"valid": False, "reason": f"anchor_chain_broken_line_{idx}", "anchored_at": None}

        stored_hmac = rec.get("anchor_hmac")
        body = {k: v for k, v in rec.items() if k != "anchor_hmac"}
        expected_hmac = _compute_anchor_hmac(body)
        if not stored_hmac or not hmac.compare_digest(str(stored_hmac), expected_hmac):
            return {"valid": False, "reason": f"anchor_hmac_invalid_line_{idx}", "anchored_at": None}

        expected_prev = hashlib.sha256(ln.encode("utf-8")).hexdigest()
        if rec.get("record_type") == "run_anchor" and rec.get("run_id") == run_id:
            matched_rec = rec

    if not matched_rec:
        return {"valid": False, "reason": "run_anchor_not_found", "anchored_at": None}

    if (
        matched_rec.get("run_merkle_root") != expected_run_merkle_root
        or matched_rec.get("evidence_merkle_root") != expected_evidence_root
        or matched_rec.get("claims_merkle_root") != expected_claims_root
        or matched_rec.get("artifact_sha256") != expected_artifact_sha256
    ):
        return {"valid": False, "reason": "anchor_merkle_or_artifact_mismatch", "anchored_at": matched_rec.get("created_at_utc")}

    return {"valid": True, "reason": None, "anchored_at": matched_rec.get("created_at_utc")}


def reconcile_pending_anchors(db, anchor_path: Optional[Path] = None) -> dict[str, int]:
    """
    Idempotent startup/recovery reconciliation for v2.4 manifests in pending/failed anchor states.
    """
    from app.models.experiments import ExperimentArtifact, ExperimentRun, ExperimentRunManifest

    pending_manifests = (
        db.query(ExperimentRunManifest)
        .filter(
            ExperimentRunManifest.evidence_schema_version == "v2.4",
            ExperimentRunManifest.anchor_status.in_(["pending", "failed"]),
        )
        .all()
    )
    reconciled = 0
    failed = 0
    for man in pending_manifests:
        run = db.query(ExperimentRun).filter(ExperimentRun.id == man.run_id).first()
        art = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == man.run_id).first()
        if not run or run.status != "completed" or not man.run_merkle_root or not art:
            continue
        try:
            res = append_integrity_anchor(
                run_id=man.run_id,
                run_merkle_root=man.run_merkle_root,
                evidence_merkle_root=man.evidence_merkle_root or "",
                claims_merkle_root=man.claims_merkle_root or "",
                artifact_sha256=art.sha256_hash,
                anchor_path=anchor_path,
            )
            man.anchor_status = "anchored"
            man.anchor_error = None
            if res.get("anchored_at"):
                man.anchored_at = datetime.fromisoformat(res["anchored_at"])
            reconciled += 1
        except Exception as exc:
            man.anchor_status = "failed"
            man.anchor_error = str(exc)
            failed += 1
    if reconciled or failed:
        db.commit()
    return {"reconciled": reconciled, "failed": failed}
