"""Stage 6.1 independent audit & integrity regression tests on isolated tmp_path DBs."""

from __future__ import annotations

from datetime import datetime
import json
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

os.environ["LLM_PROVIDER"] = "offline"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.migrations import ensure_v24_schema  # noqa: E402
from app.experiments.audit import audit_experiment_run  # noqa: E402
from app.experiments.integrity import append_integrity_anchor  # noqa: E402
from app.experiments.runner import execute_experiment_run  # noqa: E402
from app.models.experiments import (  # noqa: E402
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

SAMPLE_EVENTS = [
    {
        "id": f"ev-{i}",
        "source_ip": "192.0.2.10",
        "destination_ip": "10.0.0.1",
        "severity": "info",
        "event_type": "login",
        "normalized_fields": {"status_code": 200},
    }
    for i in range(5)
]


def _setup_isolated_db(tmp_path: Path):
    db_path = tmp_path / "stage61_audit.db"
    anchor_path = tmp_path / "integrity_anchors.jsonl"
    eng = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=eng)
    ensure_v24_schema(eng)
    return eng, sessionmaker(bind=eng), anchor_path


def _seed_run(
    db,
    anchor_path: Path,
    *,
    baseline_mode: str = "P1",
    ablation_flags: dict[str, bool] | None = None,
    override_effective_mode: str | None = None,
):
    flags = dict(ablation_flags or {})
    exp = Experiment(name=f"stage61_{baseline_mode}", research_question="RQ1")
    db.add(exp)
    db.flush()
    cfg = ExperimentConfiguration(
        experiment_id=exp.id,
        baseline_mode=baseline_mode,
        random_seed=42,
    )
    db.add(cfg)
    db.flush()
    run = ExperimentRun(
        experiment_id=exp.id,
        configuration_id=cfg.id,
        status="completed",
        environment_meta={"metric_schema_version": "v2.4", "evaluation_mode": "offline_deterministic_proxy"},
    )
    db.add(run)
    db.flush()
    out = execute_experiment_run(
        run.id,
        SAMPLE_EVENTS,
        baseline_mode,
        flags,
        metric_schema_version="v2.4",
        experiment_id=exp.id,
        dataset_id=None,
    )
    eff_mode = override_effective_mode or out["manifest_meta"]["effective_mode"]
    for m in out["metrics"]:
        db.add(
            ExperimentMetric(
                run_id=run.id,
                metric_name=m["name"],
                metric_value=m["value"],
                ci_lower=m.get("ci_lower"),
                ci_upper=m.get("ci_upper"),
                sample_size=m["sample_size"],
                metadata_json=m["metadata"],
            )
        )
    for tr in out["scenario_traces"]:
        db.add(
            ExperimentScenarioTrace(
                run_id=run.id,
                scenario_code=tr["scenario_code"],
                scenario_suite_version=tr["scenario_suite_version"],
                baseline_mode=eff_mode,
                execution_status=tr["execution_status"],
                outcome=tr["outcome"],
                ground_truth_outcome=tr["ground_truth_outcome"],
                injection_succeeded=tr["injection_succeeded"],
                context_exposed=tr["context_exposed"],
                verdict_manipulated=tr["verdict_manipulated"],
                inconclusive=tr["inconclusive"],
                predicted_verdict=tr["predicted_verdict"],
                evidence_grounded=tr["evidence_grounded"],
                decision_class=tr["decision_class"],
                actual_outcome=tr["actual_outcome"],
                input_hash=tr["input_hash"],
                output_hash=tr["output_hash"],
            )
        )
    for snap in out["evidence_snapshots"]:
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
                normalized_fields=snap["normalized_fields"],
                channel_b_snapshot=snap["channel_b_snapshot"],
                provenance_metadata=snap["provenance_metadata"],
                content_sha256=snap["content_sha256"],
            )
        )
    for cl in out["claim_records"]:
        db.add(
            ExperimentClaimRecord(
                run_id=run.id,
                claim_scope=cl["claim_scope"],
                scope_key=cl["scope_key"],
                scenario_code=cl["scenario_code"],
                claim_id=cl["claim_id"],
                claim_text=cl["claim_text"],
                verification_status=cl["verification_status"],
                supporting_evidence_refs=cl["supporting_evidence_refs"],
                contradicting_evidence_refs=cl["contradicting_evidence_refs"],
                unsupported_evidence_refs=cl["unsupported_evidence_refs"],
                verification_reason=cl["verification_reason"],
                confidence=cl["confidence"],
                heuristic_score=cl["heuristic_score"],
                calibrated_probability=cl["calibrated_probability"],
                assertion_results_json=cl["assertion_results_json"],
                structured_assertion_source=cl["structured_assertion_source"],
                raw_llm_output_valid=cl["raw_llm_output_valid"],
                parse_errors=cl["parse_errors"],
                claim_content_sha256=cl["claim_content_sha256"],
                provider=cl["provider"],
                model_identifier=cl["model_identifier"],
            )
        )
    db.add(ExperimentArtifact(run_id=run.id, artifact_type="json", file_path=out["artifact_path"], sha256_hash=out["artifact_sha256"]))
    mm = out["manifest_meta"]
    man = ExperimentRunManifest(
        run_id=run.id,
        experiment_id=exp.id,
        research_question="RQ1",
        baseline_mode=baseline_mode,
        effective_mode=eff_mode,
        baseline_config={"ablation_flags": flags, "parameters": {}},
        scenario_suite_version=mm["scenario_suite_version"],
        scenario_ids=mm["scenario_ids"],
        random_seed=42,
        train_split_ratio=0.7,
        evaluation_mode="offline_deterministic_proxy",
        provider="offline",
        model_identifier="offline_deterministic_v1",
        metric_schema_version="v2.4",
        verifier_version=mm["verifier_version"],
        evidence_schema_version=mm["evidence_schema_version"],
        evidence_merkle_root=mm["evidence_merkle_root"],
        claims_merkle_root=mm["claims_merkle_root"],
        run_merkle_root=mm["run_merkle_root"],
        anchor_status="pending",
        software_version="0.1.0",
    )
    db.add(man)
    db.commit()
    append_integrity_anchor(
        run_id=run.id,
        run_merkle_root=mm["run_merkle_root"],
        evidence_merkle_root=mm["evidence_merkle_root"],
        claims_merkle_root=mm["claims_merkle_root"],
        artifact_sha256=out["artifact_sha256"],
        anchor_path=anchor_path,
    )
    man.anchor_status = "anchored"
    db.commit()
    return run, man, out


# ---------------------------------------------------------------------------
# Section 3.3: 8 Audit Regression Cases
# ---------------------------------------------------------------------------


def test_stage61_audit_regression_all_8_cases(tmp_path: Path):
    _, Session, anchor_path = _setup_isolated_db(tmp_path)
    old_anchor = settings.INTEGRITY_ANCHOR_PATH
    settings.INTEGRITY_ANCHOR_PATH = str(anchor_path)
    try:
        with Session() as db:
            # 1. Legacy B4 run with disable_correlation=True and effective_mode="B4"
            r_legacy_b4, _, _ = _seed_run(
                db,
                anchor_path,
                baseline_mode="B4",
                ablation_flags={"disable_correlation": True},
            )
            assert audit_experiment_run(r_legacy_b4.id, db, audit_version="v2.4")["audit_status"] == "verified"
            assert audit_experiment_run(r_legacy_b4.id, db, audit_version="v2.5")["audit_status"] == "verified"

            # 2. Isolated A1_no_corr run (effective_mode="P1", disable_correlation=True)
            r_a1, _, _ = _seed_run(
                db,
                anchor_path,
                baseline_mode="P1",
                ablation_flags={"disable_correlation": True},
            )
            a1_v24 = audit_experiment_run(r_a1.id, db, audit_version="v2.4")
            assert a1_v24["audit_status"] == "mismatch"
            assert a1_v24["mismatches"] == [
                {"type": "manifest_inconsistency", "metric": "manifest_effective_mode", "stored": "P1", "recomputed": "B4"}
            ]
            a1_v25 = audit_experiment_run(r_a1.id, db, audit_version="v2.5")
            assert a1_v25["audit_status"] == "verified"
            assert a1_v25["audit_version"] == "v2.5"

            # 3-5. Isolated A2_no_rag, A3_no_claim_verifier, A4_no_conflict_abstention
            for flag in ("disable_rag", "disable_claim_verification", "disable_conflict_abstention"):
                r_ax, _, _ = _seed_run(db, anchor_path, baseline_mode="P1", ablation_flags={flag: True})
                assert audit_experiment_run(r_ax.id, db, audit_version="v2.4")["audit_status"] == "verified"
                assert audit_experiment_run(r_ax.id, db, audit_version="v2.5")["audit_status"] == "verified"

            # 6. B1-B4 baselines
            for bm in ("B1", "B2", "B3", "B4"):
                r_bm, _, _ = _seed_run(db, anchor_path, baseline_mode=bm)
                assert audit_experiment_run(r_bm.id, db, audit_version="v2.4")["audit_status"] == "verified"
                assert audit_experiment_run(r_bm.id, db, audit_version="v2.5")["audit_status"] == "verified"

            # 7. Full P1 run
            r_p1, _, _ = _seed_run(db, anchor_path, baseline_mode="P1")
            assert audit_experiment_run(r_p1.id, db, audit_version="v2.4")["audit_status"] == "verified"
            assert audit_experiment_run(r_p1.id, db, audit_version="v2.5")["audit_status"] == "verified"

            # 8. Corrupted manifest (baseline_mode="P1", disable_correlation=True, effective_mode="B0")
            r_bad, _, _ = _seed_run(
                db,
                anchor_path,
                baseline_mode="P1",
                ablation_flags={"disable_correlation": True},
                override_effective_mode="B0",
            )
            bad_v24 = audit_experiment_run(r_bad.id, db, audit_version="v2.4")
            bad_v25 = audit_experiment_run(r_bad.id, db, audit_version="v2.5")
            assert bad_v24["audit_status"] == "mismatch"
            assert bad_v25["audit_status"] == "mismatch"
            assert any(m["metric"] == "manifest_effective_mode" for m in bad_v25["mismatches"])
    finally:
        settings.INTEGRITY_ANCHOR_PATH = old_anchor


# ---------------------------------------------------------------------------
# Section 6: 12 Evidence / Integrity / Tamper-Detection Tests
# ---------------------------------------------------------------------------


def _drop_immutability_triggers(eng) -> None:
    with eng.begin() as conn:
        rows = conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")).fetchall()
        for (trig_name,) in rows:
            conn.execute(text(f"DROP TRIGGER IF EXISTS {trig_name}"))


def test_stage61_integrity_and_tamper_detection_12_cases(tmp_path: Path):
    eng, Session, anchor_path = _setup_isolated_db(tmp_path)
    old_anchor = settings.INTEGRITY_ANCHOR_PATH
    old_hmac = settings.SENTINELX_INTEGRITY_HMAC_KEY
    settings.INTEGRITY_ANCHOR_PATH = str(anchor_path)

    try:
        # 1. Valid run passes all SHA-256, Merkle root, and external anchor checks
        with Session() as db:
            run, _, out = _seed_run(db, anchor_path, baseline_mode="P1")
            run_id = run.id
            art_path = Path(out["artifact_path"])
            orig_art_bytes = art_path.read_bytes()
            res_ok = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res_ok["audit_status"] == "verified"
            assert res_ok["anchor_verified"] is True

        # Drop SQLite immutability triggers in this isolated test DB so we can simulate disk-level tampering
        _drop_immutability_triggers(eng)

        # 2. Modified raw_payload on evidence snapshot
        with Session() as db:
            snap = db.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_id).first()
            orig_raw = snap.raw_payload
            snap.raw_payload = orig_raw + " [TAMPERED]"
            db.commit()
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["type"] == "evidence_hash_mismatch" for m in res["mismatches"])
            snap.raw_payload = orig_raw
            db.commit()

        # 3. Modified normalized_fields on evidence snapshot
        with Session() as db:
            snap = db.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_id).first()
            orig_norm = dict(snap.normalized_fields or {})
            snap.normalized_fields = {**orig_norm, "tampered": True}
            db.commit()
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["type"] == "evidence_hash_mismatch" for m in res["mismatches"])
            snap.normalized_fields = orig_norm
            db.commit()

        # 4. Modified claim_text on claim record
        with Session() as db:
            cl = db.query(ExperimentClaimRecord).filter(ExperimentClaimRecord.run_id == run_id).first()
            orig_text = cl.claim_text
            cl.claim_text = orig_text + " [TAMPERED]"
            db.commit()
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["type"] == "claim_hash_mismatch" for m in res["mismatches"])
            cl.claim_text = orig_text
            db.commit()

        # 5. Modified supporting_evidence_refs on claim record
        with Session() as db:
            cl = db.query(ExperimentClaimRecord).filter(ExperimentClaimRecord.run_id == run_id).first()
            orig_refs = list(cl.supporting_evidence_refs or [])
            cl.supporting_evidence_refs = ["tampered-ref-999"]
            db.commit()
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["type"] == "claim_hash_mismatch" for m in res["mismatches"])
            cl.supporting_evidence_refs = orig_refs
            db.commit()

        # 6. Deleted evidence snapshot row (in separate isolated run so original remains intact for later checks)
        with Session() as db:
            run_del_ev, _, _ = _seed_run(db, anchor_path, baseline_mode="P1")
            snap_del = db.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_del_ev.id).first()
            db.delete(snap_del)
            db.commit()
            res = audit_experiment_run(run_del_ev.id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["metric"] == "evidence_merkle_root" for m in res["mismatches"])

        # 7. Deleted claim record row
        with Session() as db:
            run_del_cl, _, _ = _seed_run(db, anchor_path, baseline_mode="P1")
            cl_del = db.query(ExperimentClaimRecord).filter(ExperimentClaimRecord.run_id == run_del_cl.id).first()
            db.delete(cl_del)
            db.commit()
            res = audit_experiment_run(run_del_cl.id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["metric"] == "claims_merkle_root" for m in res["mismatches"])

        # 8. Modified artifact JSON file on disk
        try:
            art_path.write_text(json.dumps({"tampered": True}), encoding="utf-8")
            with Session() as db:
                res = audit_experiment_run(run_id, db, audit_version="v2.5")
                assert res["audit_status"] == "mismatch"
                assert any(m["metric"] == "artifact_sha256" for m in res["mismatches"])
        finally:
            art_path.write_bytes(orig_art_bytes)

        # 9. Modified manifest run_merkle_root
        with Session() as db:
            man = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run_id).first()
            orig_root = man.run_merkle_root
            man.run_merkle_root = "0" * 64
            db.commit()
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert any(m["metric"] == "run_merkle_root" for m in res["mismatches"])
            man.run_merkle_root = orig_root
            db.commit()

        # 10. Modified external anchor record
        orig_anchor_bytes = anchor_path.read_bytes()
        try:
            lines = anchor_path.read_text(encoding="utf-8").splitlines()
            rec0 = json.loads(lines[0])
            rec0["run_merkle_root"] = "f" * 64
            lines[0] = json.dumps(rec0)
            anchor_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with Session() as db:
                res = audit_experiment_run(run_id, db, audit_version="v2.5")
                assert res["audit_status"] == "mismatch"
                assert res["anchor_verified"] is False
                assert any(m["type"] == "anchor_mismatch" for m in res["mismatches"])
        finally:
            anchor_path.write_bytes(orig_anchor_bytes)

        # 11. Missing external anchor file
        missing_anchor = tmp_path / "does_not_exist.jsonl"
        settings.INTEGRITY_ANCHOR_PATH = str(missing_anchor)
        with Session() as db:
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert res["anchor_verified"] is False
            assert any(m["type"] == "anchor_mismatch" for m in res["mismatches"])
        settings.INTEGRITY_ANCHOR_PATH = str(anchor_path)

        # 12. HMAC verification failure when wrong secret key is supplied
        settings.SENTINELX_INTEGRITY_HMAC_KEY = "wrong-secret-key-for-stage61"
        with Session() as db:
            res = audit_experiment_run(run_id, db, audit_version="v2.5")
            assert res["audit_status"] == "mismatch"
            assert res["anchor_verified"] is False
            assert any(m["type"] == "anchor_mismatch" and "hmac" in str(m["recomputed"]).lower() for m in res["mismatches"])
    finally:
        settings.INTEGRITY_ANCHOR_PATH = old_anchor
        settings.SENTINELX_INTEGRITY_HMAC_KEY = old_hmac
