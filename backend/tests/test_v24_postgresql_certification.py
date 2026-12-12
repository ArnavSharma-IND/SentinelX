from datetime import datetime
import json
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.migrations import ensure_v24_schema, purge_v24_run_with_tombstone  # noqa: E402
from app.experiments.audit import audit_experiment_run  # noqa: E402
from app.experiments.integrity import (  # noqa: E402
    append_integrity_anchor,
    compute_evidence_snapshot_sha256,
    reconcile_pending_anchors,
)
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

PG_ADMIN_URL = os.environ.get("SENTINELX_PG_ADMIN_URL", "")
PG_APP_URL = os.environ.get("SENTINELX_PG_APP_URL", "")

pytestmark = pytest.mark.skipif(
    not (PG_ADMIN_URL and PG_APP_URL),
    reason="PostgreSQL certification URLs (SENTINELX_PG_ADMIN_URL, SENTINELX_PG_APP_URL) not configured",
)


def _persist_v24_run(db, events, anchor_path: Path):
    exp = Experiment(name="pg v24 cert", research_question="RQ1")
    db.add(exp)
    db.flush()
    cfg = ExperimentConfiguration(experiment_id=exp.id, baseline_mode="P1", random_seed=42)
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
    out = execute_experiment_run(run.id, events, "P1", {}, metric_schema_version="v2.4", experiment_id=exp.id)
    for m in out["metrics"]:
        db.add(ExperimentMetric(run_id=run.id, metric_name=m["name"], metric_value=m["value"], ci_lower=m.get("ci_lower"), ci_upper=m.get("ci_upper"), sample_size=m["sample_size"], metadata_json=m["metadata"]))
    for tr in out["scenario_traces"]:
        db.add(ExperimentScenarioTrace(run_id=run.id, scenario_code=tr["scenario_code"], scenario_suite_version=tr["scenario_suite_version"], baseline_mode="P1", execution_status=tr["execution_status"], outcome=tr["outcome"], ground_truth_outcome=tr["ground_truth_outcome"], injection_succeeded=tr["injection_succeeded"], context_exposed=tr["context_exposed"], verdict_manipulated=tr["verdict_manipulated"], inconclusive=tr["inconclusive"], predicted_verdict=tr["predicted_verdict"], evidence_grounded=tr["evidence_grounded"], decision_class=tr["decision_class"], actual_outcome=tr["actual_outcome"], input_hash=tr["input_hash"], output_hash=tr["output_hash"]))
    for s in out["evidence_snapshots"]:
        raw_ts = s.get("event_timestamp")
        parsed_ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")) if isinstance(raw_ts, str) else raw_ts
        db.add(ExperimentEvidenceSnapshot(run_id=run.id, evidence_scope=s["evidence_scope"], scope_key=s["scope_key"], scenario_code=s.get("scenario_code"), dataset_id=s.get("dataset_id"), evidence_id=s["evidence_id"], event_timestamp=parsed_ts, source_provenance=s["source_provenance"], raw_payload=s["raw_payload"], normalized_fields=s["normalized_fields"], channel_b_snapshot=s["channel_b_snapshot"], provenance_metadata=s["provenance_metadata"], content_sha256=s["content_sha256"]))
    for c in out["claim_records"]:
        db.add(ExperimentClaimRecord(run_id=run.id, claim_scope=c["claim_scope"], scope_key=c["scope_key"], scenario_code=c["scenario_code"], claim_id=c["claim_id"], claim_text=c["claim_text"], verification_status=c["verification_status"], supporting_evidence_refs=c["supporting_evidence_refs"], contradicting_evidence_refs=c["contradicting_evidence_refs"], unsupported_evidence_refs=c["unsupported_evidence_refs"], verification_reason=c["verification_reason"], confidence=c["confidence"], heuristic_score=c["heuristic_score"], calibrated_probability=c["calibrated_probability"], assertion_results_json=c["assertion_results_json"], structured_assertion_source=c["structured_assertion_source"], raw_llm_output_valid=c["raw_llm_output_valid"], parse_errors=c["parse_errors"], claim_content_sha256=c["claim_content_sha256"], provider=c["provider"], model_identifier=c["model_identifier"]))
    db.add(ExperimentArtifact(run_id=run.id, artifact_type="json", file_path=out["artifact_path"], sha256_hash=out["artifact_sha256"]))
    mm = out["manifest_meta"]
    man = ExperimentRunManifest(
        run_id=run.id,
        experiment_id=exp.id,
        research_question="RQ1",
        baseline_mode="P1",
        effective_mode="P1",
        baseline_config={"ablation_flags": {}, "parameters": {}},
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
    anc = append_integrity_anchor(
        run_id=run.id,
        run_merkle_root=mm["run_merkle_root"],
        evidence_merkle_root=mm["evidence_merkle_root"],
        claims_merkle_root=mm["claims_merkle_root"],
        artifact_sha256=out["artifact_sha256"],
        anchor_path=anchor_path,
    )
    man.anchor_status = "anchored"
    db.commit()
    return run, man, out, anc


def test_postgresql_migration_permissions_immutability_and_recovery(tmp_path: Path):
    old_ap = settings.INTEGRITY_ANCHOR_PATH
    anchor_p = tmp_path / "pg_anchors.jsonl"
    settings.INTEGRITY_ANCHOR_PATH = str(anchor_p)

    admin_eng = create_engine(PG_ADMIN_URL)
    app_eng = create_engine(PG_APP_URL)

    events = [
        {"id": f"ev-{i}", "source_ip": "192.0.2.10", "destination_ip": "10.0.0.1", "severity": "info", "event_type": "login", "normalized_fields": {"status_code": 200}}
        for i in range(5)
    ]

    try:
        # 1. Fresh PostgreSQL migration & idempotency
        Base.metadata.drop_all(bind=admin_eng)
        Base.metadata.create_all(bind=admin_eng)
        mig1 = ensure_v24_schema(admin_eng)
        mig2 = ensure_v24_schema(admin_eng)
        assert mig2["immutability_triggers"] == "postgresql_installed"

        insp = inspect(admin_eng)
        snap_cols = {c["name"]: c for c in insp.get_columns("experiment_evidence_snapshots")}
        assert {"evidence_scope", "scope_key", "content_sha256", "normalized_fields", "channel_b_snapshot"}.issubset(snap_cols.keys())

        # Grant restricted runtime privileges to sentinelx_app (no UPDATE/DELETE/TRUNCATE on protected tables)
        with admin_eng.begin() as conn:
            conn.execute(text("GRANT USAGE ON SCHEMA public TO sentinelx_app"))
            conn.execute(text("GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO sentinelx_app"))
            conn.execute(text("GRANT UPDATE ON experiment_runs, experiment_run_manifests TO sentinelx_app"))
            conn.execute(text("REVOKE UPDATE, DELETE, TRUNCATE ON experiment_evidence_snapshots, experiment_claim_records FROM sentinelx_app"))
            conn.execute(text("REVOKE DELETE, TRUNCATE ON experiment_runs, experiment_run_manifests FROM sentinelx_app"))

            # Verify role properties
            is_super = conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = 'sentinelx_app'")).scalar()
            assert is_super is False
            owner = conn.execute(text("SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='experiment_evidence_snapshots'")).scalar()
            assert owner == "sentinelx_admin"

        # 2. Functional v2.4 run as restricted sentinelx_app role
        AppSession = sessionmaker(bind=app_eng)
        with AppSession() as db:
            run, man, out, _ = _persist_v24_run(db, events, anchor_p)
            run_id = run.id
            au = audit_experiment_run(run_id, db)
            assert au["audit_status"] == "verified"
            assert au["anchor_verified"] is True
            assert au["evidence_snapshot_count"] == 52  # 5 dataset + 47 scenario snapshots
            assert all(c.calibrated_probability is None for c in db.query(ExperimentClaimRecord).filter(ExperimentClaimRecord.run_id == run_id).all())

        # Compare Merkle root parity against SQLite for identical fixture
        old_art_dir = settings.ARTIFACT_DIR
        settings.ARTIFACT_DIR = str(tmp_path / "sq_artifacts")
        sqlite_eng = create_engine(f"sqlite:///{tmp_path / 'parity.db'}")
        Base.metadata.create_all(bind=sqlite_eng)
        ensure_v24_schema(sqlite_eng)
        out_sq = execute_experiment_run(run_id, events, "P1", {}, metric_schema_version="v2.4", experiment_id=run.experiment_id)
        settings.ARTIFACT_DIR = old_art_dir
        assert out_sq["manifest_meta"]["evidence_merkle_root"] == out["manifest_meta"]["evidence_merkle_root"]
        assert out_sq["manifest_meta"]["claims_merkle_root"] == out["manifest_meta"]["claims_merkle_root"]
        assert out_sq["manifest_meta"]["run_merkle_root"] == out["manifest_meta"]["run_merkle_root"]
        Path(out_sq["artifact_path"]).unlink(missing_ok=True)
        sqlite_eng.dispose()

        # 3. Application-role immutability & CRITICAL retention-bypass tests (as sentinelx_app)
        for bad_sql in (
            f"UPDATE experiment_evidence_snapshots SET raw_payload = 'hack' WHERE run_id = '{run_id}'",
            f"DELETE FROM experiment_evidence_snapshots WHERE run_id = '{run_id}'",
            f"UPDATE experiment_claim_records SET claim_text = 'hack' WHERE run_id = '{run_id}'",
            f"DELETE FROM experiment_claim_records WHERE run_id = '{run_id}'",
            f"DELETE FROM experiment_runs WHERE id = '{run_id}'",
            "TRUNCATE experiment_evidence_snapshots",
            f"SELECT sentinelx_authorized_purge_v24_run('{run_id}')",
        ):
            with pytest.raises((ProgrammingError, DBAPIError)):
                with app_eng.begin() as conn:
                    conn.execute(text(bad_sql))

        # CRITICAL: sentinelx_app tries to set sentinelx.allow_retention_purge = 'on' and delete
        with pytest.raises((ProgrammingError, DBAPIError)):
            with app_eng.begin() as conn:
                conn.execute(text("SET LOCAL sentinelx.allow_retention_purge = 'on'"))
                conn.execute(text(f"DELETE FROM experiment_evidence_snapshots WHERE run_id = '{run_id}'"))

        # Even if sentinelx_app is temporarily granted DELETE in a test, trigger still blocks SET LOCAL bypass!
        with admin_eng.begin() as conn:
            conn.execute(text("GRANT DELETE, UPDATE ON experiment_evidence_snapshots, experiment_claim_records, experiment_runs TO sentinelx_app"))
        try:
            with pytest.raises(DBAPIError, match="immutable_v24"):
                with app_eng.begin() as conn:
                    conn.execute(text("SET LOCAL sentinelx.allow_retention_purge = 'on'"))
                    conn.execute(text(f"DELETE FROM experiment_evidence_snapshots WHERE run_id = '{run_id}'"))
            with pytest.raises(DBAPIError, match="immutable_v24"):
                with app_eng.begin() as conn:
                    conn.execute(text(f"DELETE FROM experiment_runs WHERE id = '{run_id}'"))
        finally:
            with admin_eng.begin() as conn:
                conn.execute(text("REVOKE UPDATE, DELETE, TRUNCATE ON experiment_evidence_snapshots, experiment_claim_records, experiment_runs FROM sentinelx_app"))

        # 4. Restart & pool recreation + pending anchor recovery
        app_eng.dispose()
        app_eng2 = create_engine(PG_APP_URL)
        AppSession2 = sessionmaker(bind=app_eng2)
        with AppSession2() as db2:
            man2 = db2.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run_id).first()
            man2.anchor_status = "pending"
            db2.commit()
            assert audit_experiment_run(run_id, db2)["audit_status"] == "mismatch"
            rec1 = reconcile_pending_anchors(db2, anchor_path=anchor_p)
            rec2 = reconcile_pending_anchors(db2, anchor_path=anchor_p)
            assert rec1["reconciled"] == 1 and rec2["reconciled"] == 0
            assert len(anchor_p.read_text().splitlines()) == 1
            assert audit_experiment_run(run_id, db2)["audit_status"] == "verified"

        # 5. Tampering detection tests on PostgreSQL (using privileged retention guard to mutate/restore)
        AdminSession = sessionmaker(bind=admin_eng)
        with admin_eng.begin() as conn:
            conn.execute(text("SET LOCAL sentinelx.allow_retention_purge = 'on'"))
            snap = conn.execute(text("SELECT id, normalized_fields, content_sha256 FROM experiment_evidence_snapshots WHERE run_id = :rid AND scenario_code = 'ADV-01' LIMIT 1"), {"rid": run_id}).fetchone()
            conn.execute(text("UPDATE experiment_evidence_snapshots SET normalized_fields = CAST(:nf AS jsonb) WHERE id = :sid"), {"nf": json.dumps({**snap[1], "severity": "info"}), "sid": snap[0]})
        with AdminSession() as adb:
            assert any(m["type"] == "evidence_hash_mismatch" for m in audit_experiment_run(run_id, adb)["mismatches"])
        with admin_eng.begin() as conn:
            conn.execute(text("SET LOCAL sentinelx.allow_retention_purge = 'on'"))
            conn.execute(text("UPDATE experiment_evidence_snapshots SET normalized_fields = CAST(:nf AS jsonb) WHERE id = :sid"), {"nf": json.dumps(snap[1]), "sid": snap[0]})

        # Tamper external anchor HMAC
        lines = anchor_p.read_text().splitlines()
        bad_rec = json.loads(lines[0])
        bad_rec["anchor_hmac"] = "0" * 64
        anchor_p.write_text(json.dumps(bad_rec) + "\n")
        with AdminSession() as adb:
            res_hmac = audit_experiment_run(run_id, adb)
            assert any(m["type"] == "anchor_mismatch" and "anchor_hmac_invalid" in str(m["recomputed"]) for m in res_hmac["mismatches"])

        # 6. Authorized retention purge with tombstone anchor
        purge_v24_run_with_tombstone(
            admin_eng,
            run_id,
            "pg_cert_retention",
            lambda rid, rsn: append_integrity_anchor(
                run_id=rid,
                run_merkle_root=man.run_merkle_root,
                evidence_merkle_root=man.evidence_merkle_root,
                claims_merkle_root=man.claims_merkle_root,
                artifact_sha256=out["artifact_sha256"],
                record_type="tombstone",
                reason=rsn,
                anchor_path=anchor_p,
            ),
        )
        with AdminSession() as adb:
            assert adb.query(ExperimentRun).filter(ExperimentRun.id == run_id).first() is None

        app_eng2.dispose()
        Path(out["artifact_path"]).unlink(missing_ok=True)
    finally:
        settings.INTEGRITY_ANCHOR_PATH = old_ap
        admin_eng.dispose()
        app_eng.dispose()
