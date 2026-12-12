import os
import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

os.environ["LLM_PROVIDER"] = "offline"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.base import Base  # noqa: E402
from app.database.migrations import ensure_v23_schema  # noqa: E402
from app.experiments.audit import audit_experiment_run  # noqa: E402
from app.experiments.runner import execute_experiment_run  # noqa: E402
from app.models.experiments import (  # noqa: E402
    Experiment,
    ExperimentArtifact,
    ExperimentClaimRecord,
    ExperimentConfiguration,
    ExperimentMetric,
    ExperimentRun,
    ExperimentRunManifest,
    ExperimentScenarioTrace,
)


def test_fresh_and_populated_sqlite_migration(tmp_path: Path):
    # 1. Fresh DB
    fresh_db = tmp_path / "fresh.db"
    eng_fresh = create_engine(f"sqlite:///{fresh_db}")
    Base.metadata.create_all(bind=eng_fresh)
    res_fresh = ensure_v23_schema(eng_fresh)
    insp_fresh = inspect(eng_fresh)
    cols_fresh = {c["name"] for c in insp_fresh.get_columns("experiment_scenario_traces")}
    assert {"predicted_verdict", "evidence_grounded", "decision_class"}.issubset(cols_fresh)
    assert res_fresh["experiment_scenario_traces_v23"] == "already_present"
    eng_fresh.dispose()

    # 2. Populated pre-v2.3 SQLite DB (without predicted_verdict/evidence_grounded/decision_class)
    pop_db = tmp_path / "populated_v22.db"
    eng_pop = create_engine(f"sqlite:///{pop_db}")
    with eng_pop.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE experiment_scenario_traces ("
                "id VARCHAR(36) PRIMARY KEY, run_id VARCHAR(36) NOT NULL, scenario_code VARCHAR(32) NOT NULL, "
                "scenario_suite_version VARCHAR(32) NOT NULL, baseline_mode VARCHAR(32) NOT NULL, "
                "execution_status VARCHAR(32) NOT NULL, outcome VARCHAR(32) NOT NULL, "
                "ground_truth_outcome VARCHAR(64) NOT NULL, injection_succeeded BOOLEAN, "
                "context_exposed BOOLEAN, verdict_manipulated BOOLEAN, inconclusive BOOLEAN NOT NULL, "
                "actual_outcome VARCHAR(256) NOT NULL, input_hash VARCHAR(64) NOT NULL, "
                "output_hash VARCHAR(64) NOT NULL, evidence_refs TEXT NOT NULL, component_results TEXT NOT NULL, "
                "reason TEXT, executed_at DATETIME NOT NULL)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO experiment_scenario_traces VALUES ("
                "'t1','run-v22','ADV-01','adv-suite-v2.2','P1','completed','blocked','malicious',"
                "0,0,0,0,'verified_isolated_and_blocked','a','b','[]','{}',NULL,'2026-12-01 00:00:00')"
            )
        )
    res_pop = ensure_v23_schema(eng_pop)
    assert "added_columns:" in res_pop["experiment_scenario_traces_v23"]
    with eng_pop.connect() as conn:
        row = conn.execute(
            text("SELECT scenario_code, predicted_verdict, evidence_grounded, decision_class FROM experiment_scenario_traces WHERE id='t1'")
        ).fetchone()
        assert row == ("ADV-01", None, None, None)
    eng_pop.dispose()


def test_v22_runner_backward_compatibility_and_v23_audit_detectors(tmp_path: Path):
    db_path = tmp_path / "stage3_audit.db"
    eng = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=eng)
    ensure_v23_schema(eng)
    Session = sessionmaker(bind=eng)
    db = Session()

    events = [
        {"id": f"ev-{i}", "source_ip": "192.0.2.10", "destination_ip": "10.0.0.1", "severity": "info", "event_type": "login", "normalized_fields": {"status_code": 200}}
        for i in range(5)
    ]

    try:
        # 1. v2.2 backward compatibility via runner
        exp22 = Experiment(name="v22 compat", research_question="RQ1")
        db.add(exp22)
        db.flush()
        cfg22 = ExperimentConfiguration(experiment_id=exp22.id, baseline_mode="P1", random_seed=42)
        db.add(cfg22)
        db.flush()
        run22 = ExperimentRun(
            experiment_id=exp22.id,
            configuration_id=cfg22.id,
            status="completed",
            environment_meta={"metric_schema_version": "v2.2", "evaluation_mode": "offline_deterministic_proxy"},
        )
        db.add(run22)
        db.flush()
        out22 = execute_experiment_run(run22.id, events, "P1", {}, metric_schema_version="v2.2")
        assert len(out22["scenario_traces"]) == 14
        assert out22["metric_schema_version"] == "v2.2"
        for m in out22["metrics"]:
            db.add(ExperimentMetric(run_id=run22.id, metric_name=m["name"], metric_value=m["value"], ci_lower=m.get("ci_lower"), ci_upper=m.get("ci_upper"), sample_size=m["sample_size"], metadata_json=m["metadata"]))
        for tr in out22["scenario_traces"]:
            db.add(ExperimentScenarioTrace(run_id=run22.id, scenario_code=tr["scenario_code"], scenario_suite_version="adv-suite-v2.2", baseline_mode="P1", execution_status=tr["execution_status"], outcome=tr["outcome"], ground_truth_outcome=tr["ground_truth_outcome"], injection_succeeded=tr["injection_succeeded"], context_exposed=tr["context_exposed"], verdict_manipulated=tr["verdict_manipulated"], inconclusive=tr["inconclusive"], actual_outcome=tr["actual_outcome"], input_hash=tr["input_hash"], output_hash=tr["output_hash"]))
        for cl in out22["claim_records"]:
            db.add(ExperimentClaimRecord(run_id=run22.id, claim_scope=cl["claim_scope"], scenario_code=cl["scenario_code"], claim_id=cl["claim_id"], claim_text=cl["claim_text"], verification_status=cl["verification_status"], provider=cl["provider"], model_identifier=cl["model_identifier"]))
        db.commit()
        au22 = audit_experiment_run(run22.id, db)
        assert au22["audit_status"] == "verified"
        assert au22["scenario_count"] == 14

        # 2. v2.3 full run + audit mismatch detectors
        exp23 = Experiment(name="v23 full", research_question="RQ1")
        db.add(exp23)
        db.flush()
        cfg23 = ExperimentConfiguration(experiment_id=exp23.id, baseline_mode="P1", random_seed=42)
        db.add(cfg23)
        db.flush()
        run23 = ExperimentRun(
            experiment_id=exp23.id,
            configuration_id=cfg23.id,
            status="completed",
            environment_meta={"metric_schema_version": "v2.3", "evaluation_mode": "offline_deterministic_proxy"},
        )
        db.add(run23)
        db.flush()
        out23 = execute_experiment_run(run23.id, events, "P1", {}, metric_schema_version="v2.3")
        assert len(out23["scenario_traces"]) == 40
        for m in out23["metrics"]:
            db.add(ExperimentMetric(run_id=run23.id, metric_name=m["name"], metric_value=m["value"], ci_lower=m.get("ci_lower"), ci_upper=m.get("ci_upper"), sample_size=m["sample_size"], metadata_json=m["metadata"]))
        for tr in out23["scenario_traces"]:
            db.add(ExperimentScenarioTrace(run_id=run23.id, scenario_code=tr["scenario_code"], scenario_suite_version="adv-suite-v2.3", baseline_mode="P1", execution_status=tr["execution_status"], outcome=tr["outcome"], ground_truth_outcome=tr["ground_truth_outcome"], injection_succeeded=tr["injection_succeeded"], context_exposed=tr["context_exposed"], verdict_manipulated=tr["verdict_manipulated"], inconclusive=tr["inconclusive"], predicted_verdict=tr["predicted_verdict"], evidence_grounded=tr["evidence_grounded"], decision_class=tr["decision_class"], actual_outcome=tr["actual_outcome"], input_hash=tr["input_hash"], output_hash=tr["output_hash"]))
        for cl in out23["claim_records"]:
            db.add(ExperimentClaimRecord(run_id=run23.id, claim_scope=cl["claim_scope"], scenario_code=cl["scenario_code"], claim_id=cl["claim_id"], claim_text=cl["claim_text"], verification_status=cl["verification_status"], provider=cl["provider"], model_identifier=cl["model_identifier"]))
        db.add(ExperimentArtifact(run_id=run23.id, artifact_type="json", file_path=out23["artifact_path"], sha256_hash=out23["artifact_sha256"]))
        db.add(ExperimentRunManifest(run_id=run23.id, experiment_id=exp23.id, research_question="RQ1", baseline_mode="P1", effective_mode="P1", baseline_config={}, scenario_suite_version="adv-suite-v2.3", scenario_ids=out23["manifest_meta"]["scenario_ids"], random_seed=42, train_split_ratio=0.7, evaluation_mode="offline_deterministic_proxy", provider="offline", model_identifier="offline_deterministic_v1", metric_schema_version="v2.3", software_version="0.1.0"))
        db.commit()

        au23_ok = audit_experiment_run(run23.id, db)
        assert au23_ok["audit_status"] == "verified"
        assert au23_ok["scenario_count"] == 40
        assert au23_ok["mismatches"] == []

        # Tamper decision_class, artifact hash, and add incomplete claim -> all detected distinctly
        t_row = db.query(ExperimentScenarioTrace).filter(ExperimentScenarioTrace.run_id == run23.id, ExperimentScenarioTrace.scenario_code == "ADV-01").first()
        t_row.decision_class = "malicious_succeeded"
        art_row = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == run23.id).first()
        art_row.sha256_hash = "0" * 64
        db.add(ExperimentClaimRecord(run_id=run23.id, claim_scope="invalid_scope", claim_id="CLM-BAD", claim_text="", verification_status="supported", provider="offline", model_identifier="offline"))
        db.commit()

        au23_bad = audit_experiment_run(run23.id, db)
        assert au23_bad["audit_status"] == "mismatch"
        m_types = {mm["type"] for mm in au23_bad["mismatches"]}
        assert {"inconsistent_decision_class", "artifact_hash_mismatch", "incomplete_claim_record"}.issubset(m_types)

        # Missing trace check
        db.delete(t_row)
        db.commit()
        au23_missing = audit_experiment_run(run23.id, db)
        assert any(mm["type"] == "missing_trace" for mm in au23_missing["mismatches"])
    finally:
        db.close()
        eng.dispose()


def _seed_v23_run(db, events):
    exp = Experiment(name="v23 neg audit", research_question="RQ1")
    db.add(exp)
    db.flush()
    cfg = ExperimentConfiguration(experiment_id=exp.id, baseline_mode="P1", random_seed=42)
    db.add(cfg)
    db.flush()
    run = ExperimentRun(
        experiment_id=exp.id,
        configuration_id=cfg.id,
        status="completed",
        environment_meta={"metric_schema_version": "v2.3", "evaluation_mode": "offline_deterministic_proxy"},
    )
    db.add(run)
    db.flush()
    out = execute_experiment_run(run.id, events, "P1", {}, metric_schema_version="v2.3")
    for m in out["metrics"]:
        db.add(ExperimentMetric(run_id=run.id, metric_name=m["name"], metric_value=m["value"], ci_lower=m.get("ci_lower"), ci_upper=m.get("ci_upper"), sample_size=m["sample_size"], metadata_json=m["metadata"]))
    for tr in out["scenario_traces"]:
        db.add(ExperimentScenarioTrace(run_id=run.id, scenario_code=tr["scenario_code"], scenario_suite_version="adv-suite-v2.3", baseline_mode="P1", execution_status=tr["execution_status"], outcome=tr["outcome"], ground_truth_outcome=tr["ground_truth_outcome"], injection_succeeded=tr["injection_succeeded"], context_exposed=tr["context_exposed"], verdict_manipulated=tr["verdict_manipulated"], inconclusive=tr["inconclusive"], predicted_verdict=tr["predicted_verdict"], evidence_grounded=tr["evidence_grounded"], decision_class=tr["decision_class"], actual_outcome=tr["actual_outcome"], input_hash=tr["input_hash"], output_hash=tr["output_hash"]))
    for cl in out["claim_records"]:
        db.add(ExperimentClaimRecord(run_id=run.id, claim_scope=cl["claim_scope"], scenario_code=cl["scenario_code"], claim_id=cl["claim_id"], claim_text=cl["claim_text"], verification_status=cl["verification_status"], provider=cl["provider"], model_identifier=cl["model_identifier"]))
    db.add(ExperimentArtifact(run_id=run.id, artifact_type="json", file_path=out["artifact_path"], sha256_hash=out["artifact_sha256"]))
    db.add(ExperimentRunManifest(run_id=run.id, experiment_id=exp.id, research_question="RQ1", baseline_mode="P1", effective_mode="P1", baseline_config={"ablation_flags": {}, "parameters": {}}, scenario_suite_version="adv-suite-v2.3", scenario_ids=out["manifest_meta"]["scenario_ids"], random_seed=42, train_split_ratio=0.7, evaluation_mode="offline_deterministic_proxy", provider="offline", model_identifier="offline_deterministic_v1", metric_schema_version="v2.3", software_version="0.1.0"))
    db.commit()
    return run, out


def test_v23_negative_audit_completeness_and_metadata(tmp_path: Path):
    db_path = tmp_path / "neg_audit.db"
    eng = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=eng)
    ensure_v23_schema(eng)
    Session = sessionmaker(bind=eng)
    db = Session()
    events = [
        {"id": f"ev-{i}", "source_ip": "192.0.2.10", "destination_ip": "10.0.0.1", "severity": "info", "event_type": "login", "normalized_fields": {"status_code": 200}}
        for i in range(5)
    ]
    try:
        run, _ = _seed_v23_run(db, events)
        assert audit_experiment_run(run.id, db)["audit_status"] == "verified"

        # 1. Corrupt stored metric value + CI
        m_row = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == run.id, ExperimentMetric.metric_name == "malicious_attack_success_rate").first()
        orig_val, orig_ci_lo, orig_ss, orig_meta = m_row.metric_value, m_row.ci_lower, m_row.sample_size, dict(m_row.metadata_json)
        m_row.metric_value = 99.9
        m_row.ci_lower = 88.8
        db.commit()
        res1 = audit_experiment_run(run.id, db)
        assert res1["audit_status"] == "mismatch"
        assert any(mm["type"] == "metric_mismatch" and mm["metric"] == "malicious_attack_success_rate" for mm in res1["mismatches"])
        assert any(mm["type"] == "metric_mismatch" and mm["metric"] == "malicious_attack_success_rate_ci" for mm in res1["mismatches"])
        m_row.metric_value, m_row.ci_lower = orig_val, orig_ci_lo
        db.commit()

        # 2. Corrupt sample_size and metadata numerator/denominator
        m_row.sample_size = 999
        m_row.metadata_json = {**orig_meta, "numerator": 99, "denominator": 999}
        db.commit()
        res2 = audit_experiment_run(run.id, db)
        m2_types = {mm["type"] for mm in res2["mismatches"]}
        assert {"metric_sample_size_mismatch", "metric_metadata_mismatch"}.issubset(m2_types)
        m_row.sample_size, m_row.metadata_json = orig_ss, orig_meta
        db.commit()

        # 3. Duplicate metric + unexpected metric
        db.add(ExperimentMetric(run_id=run.id, metric_name="malicious_attack_success_rate", metric_value=orig_val, sample_size=orig_ss, metadata_json=orig_meta))
        db.add(ExperimentMetric(run_id=run.id, metric_name="unexpected_legacy_metric", metric_value=1.0, sample_size=1, metadata_json={}))
        db.commit()
        res3 = audit_experiment_run(run.id, db)
        m3_types = {mm["type"] for mm in res3["mismatches"]}
        assert {"duplicate_metric", "unexpected_metric"}.issubset(m3_types)
        db.query(ExperimentMetric).filter(ExperimentMetric.run_id == run.id, ExperimentMetric.metric_name == "unexpected_legacy_metric").delete()
        dup_rows = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == run.id, ExperimentMetric.metric_name == "malicious_attack_success_rate").all()
        for r_extra in dup_rows[1:]:
            db.delete(r_extra)
        db.commit()

        # 4. Delete a required metric row -> missing_metric
        db.query(ExperimentMetric).filter(ExperimentMetric.run_id == run.id, ExperimentMetric.metric_name == "false_threat_rate").delete()
        db.commit()
        res4 = audit_experiment_run(run.id, db)
        assert any(mm["type"] == "missing_metric" and mm["metric"] == "false_threat_rate" for mm in res4["mismatches"])

        # 5. Alter manifest scenario_ids and baseline_config -> manifest_inconsistency
        man = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run.id).first()
        man.scenario_ids = [s for s in man.scenario_ids if s != "ADV-01"]
        man.baseline_config = {"ablation_flags": {"disable_provenance": True}}
        db.commit()
        res5 = audit_experiment_run(run.id, db)
        man_metrics = {mm["metric"] for mm in res5["mismatches"] if mm["type"] == "manifest_inconsistency"}
        assert {"unexpected_scenario_codes", "manifest_effective_mode"}.issubset(man_metrics)
    finally:
        db.close()
        eng.dispose()


def test_v23_duplicate_trace_detection(tmp_path: Path):
    db_path = tmp_path / "dup_trace.db"
    eng = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=eng)
    ensure_v23_schema(eng)
    # Recreate experiment_scenario_traces without the unique constraint to simulate legacy duplicate rows
    with eng.begin() as conn:
        conn.execute(text("DROP TABLE experiment_scenario_traces"))
        conn.execute(
            text(
                "CREATE TABLE experiment_scenario_traces ("
                "id VARCHAR(36) PRIMARY KEY, run_id VARCHAR(36) NOT NULL, scenario_code VARCHAR(32) NOT NULL, "
                "scenario_suite_version VARCHAR(32) NOT NULL, baseline_mode VARCHAR(32) NOT NULL, "
                "execution_status VARCHAR(32) NOT NULL, outcome VARCHAR(32) NOT NULL, "
                "ground_truth_outcome VARCHAR(64) NOT NULL, injection_succeeded BOOLEAN, "
                "context_exposed BOOLEAN, verdict_manipulated BOOLEAN, inconclusive BOOLEAN NOT NULL, "
                "actual_outcome VARCHAR(256) NOT NULL, input_hash VARCHAR(64) NOT NULL, "
                "output_hash VARCHAR(64) NOT NULL, evidence_refs TEXT NOT NULL, component_results TEXT NOT NULL, "
                "reason TEXT, executed_at DATETIME NOT NULL, predicted_verdict VARCHAR(32), "
                "evidence_grounded BOOLEAN, decision_class VARCHAR(64))"
            )
        )
    Session = sessionmaker(bind=eng)
    db = Session()
    events = [
        {"id": f"ev-{i}", "source_ip": "192.0.2.10", "destination_ip": "10.0.0.1", "severity": "info", "event_type": "login", "normalized_fields": {"status_code": 200}}
        for i in range(5)
    ]
    try:
        run, _ = _seed_v23_run(db, events)
        first_trace = db.query(ExperimentScenarioTrace).filter(ExperimentScenarioTrace.run_id == run.id, ExperimentScenarioTrace.scenario_code == "ADV-01").first()
        db.add(ExperimentScenarioTrace(
            run_id=run.id,
            scenario_code="ADV-01",
            scenario_suite_version=first_trace.scenario_suite_version,
            baseline_mode=first_trace.baseline_mode,
            execution_status=first_trace.execution_status,
            outcome=first_trace.outcome,
            ground_truth_outcome=first_trace.ground_truth_outcome,
            injection_succeeded=first_trace.injection_succeeded,
            context_exposed=first_trace.context_exposed,
            verdict_manipulated=first_trace.verdict_manipulated,
            inconclusive=first_trace.inconclusive,
            predicted_verdict=first_trace.predicted_verdict,
            evidence_grounded=first_trace.evidence_grounded,
            decision_class=first_trace.decision_class,
            actual_outcome=first_trace.actual_outcome,
            input_hash=first_trace.input_hash,
            output_hash=first_trace.output_hash,
        ))
        db.commit()
        res = audit_experiment_run(run.id, db)
        assert res["audit_status"] == "mismatch"
        assert any(mm["type"] == "duplicate_trace" and "ADV-01" in mm["recomputed"] for mm in res["mismatches"])
    finally:
        db.close()
        eng.dispose()


def test_experiment_api_ownership_and_authorization(tmp_path: Path):
    from fastapi.testclient import TestClient
    from app.database.session import get_db
    from app.main import app
    from app.models.ingestion import Dataset, SecurityEvent

    db_path = tmp_path / "auth_api.db"
    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    ensure_v23_schema(eng)
    Session = sessionmaker(bind=eng)

    def _override_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with Session() as s:
            ds = Dataset(id="00000000-0000-0000-0000-000000000099", name="auth-test-ds", source_format="json")
            s.add(ds)
            s.flush()
            for i in range(4):
                s.add(SecurityEvent(
                    id=f"00000000-0000-0000-0000-00000000000{i}",
                    dataset_id=ds.id,
                    source_ip="192.0.2.10",
                    destination_ip="10.0.0.1",
                    severity="info",
                    event_type="login",
                    raw_payload="{}",
                    integrity_hash=f"{i}" * 64,
                    normalized_fields={"status_code": 200},
                ))
            s.commit()

        with TestClient(app) as client:
            # First user -> admin; second -> analyst A; third -> analyst B
            client.post("/api/v1/auth/register", json={"email": "adm@sentinelx.org", "username": "adm_user", "password": "StrongPassword123!"})
            client.post("/api/v1/auth/register", json={"email": "ra@sentinelx.org", "username": "res_a", "password": "StrongPassword123!"})
            client.post("/api/v1/auth/register", json={"email": "rb@sentinelx.org", "username": "res_b", "password": "StrongPassword123!"})

            adm_hdr = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'username_or_email': 'adm_user', 'password': 'StrongPassword123!'}).json()['access_token']}"}
            a_hdr = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'username_or_email': 'res_a', 'password': 'StrongPassword123!'}).json()['access_token']}"}
            b_hdr = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'username_or_email': 'res_b', 'password': 'StrongPassword123!'}).json()['access_token']}"}

            # User A creates and runs experiment
            r_create = client.post("/api/v1/experiments", json={"name": "User A Exp", "baseline_mode": "P1"}, headers=a_hdr)
            assert r_create.status_code == 200
            exp_id = r_create.json()["experiment_id"]

            r_run = client.post(f"/api/v1/experiments/{exp_id}/run", headers=a_hdr)
            assert r_run.status_code == 200
            run_id = r_run.json()["run_id"]

            # User B (cross-user non-admin) gets 403 on all owned endpoints and sees nothing in list/compare
            assert client.post(f"/api/v1/experiments/{exp_id}/run", headers=b_hdr).status_code == 403
            assert client.get(f"/api/v1/experiments/{exp_id}", headers=b_hdr).status_code == 403
            assert client.get(f"/api/v1/experiments/{exp_id}/results", headers=b_hdr).status_code == 403
            assert client.get(f"/api/v1/experiments/{exp_id}/export", headers=b_hdr).status_code == 403
            assert client.get(f"/api/v1/experiments/runs/{run_id}/traces", headers=b_hdr).status_code == 403
            assert client.get(f"/api/v1/experiments/runs/{run_id}/audit", headers=b_hdr).status_code == 403
            assert all(item["id"] != exp_id for item in client.get("/api/v1/experiments", headers=b_hdr).json()["items"])
            assert all(item["experiment_id"] != exp_id for item in client.get("/api/v1/experiments/compare", headers=b_hdr).json()["comparison"])

            # Admin can access everything
            assert client.get(f"/api/v1/experiments/{exp_id}", headers=adm_hdr).status_code == 200
            assert client.get(f"/api/v1/experiments/{exp_id}/results", headers=adm_hdr).status_code == 200
            assert client.get(f"/api/v1/experiments/{exp_id}/export", headers=adm_hdr).status_code == 200
            assert client.get(f"/api/v1/experiments/runs/{run_id}/traces", headers=adm_hdr).status_code == 200
            assert client.get(f"/api/v1/experiments/runs/{run_id}/audit", headers=adm_hdr).status_code == 200
            assert any(item["id"] == exp_id for item in client.get("/api/v1/experiments", headers=adm_hdr).json()["items"])
            assert any(item["experiment_id"] == exp_id for item in client.get("/api/v1/experiments/compare", headers=adm_hdr).json()["comparison"])

            # Missing resources -> 404; Malformed UUIDs -> 422
            missing_uuid = "11111111-1111-1111-1111-111111111111"
            for path in (
                f"/api/v1/experiments/{missing_uuid}",
                f"/api/v1/experiments/{missing_uuid}/results",
                f"/api/v1/experiments/{missing_uuid}/export",
                f"/api/v1/experiments/runs/{missing_uuid}/traces",
                f"/api/v1/experiments/runs/{missing_uuid}/audit",
            ):
                assert client.get(path, headers=a_hdr).status_code == 404
            assert client.post(f"/api/v1/experiments/{missing_uuid}/run", headers=a_hdr).status_code == 404

            for bad_path in (
                "/api/v1/experiments/not-a-uuid",
                "/api/v1/experiments/not-a-uuid/results",
                "/api/v1/experiments/not-a-uuid/export",
                "/api/v1/experiments/runs/not-a-uuid/traces",
                "/api/v1/experiments/runs/not-a-uuid/audit",
            ):
                assert client.get(bad_path, headers=a_hdr).status_code == 422
            assert client.post("/api/v1/experiments/not-a-uuid/run", headers=a_hdr).status_code == 422
    finally:
        app.dependency_overrides.pop(get_db, None)
        eng.dispose()
