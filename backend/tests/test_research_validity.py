import io
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB = Path("./test_research_val.db")
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["DATABASE_URL"] = "sqlite:///./test_research_val.db"
os.environ["LLM_PROVIDER"] = "offline"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.base import Base  # noqa: E402
from app.database.session import engine  # noqa: E402
from app.experiments.metrics import compute_brier_and_ece, compute_classification_metrics  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client_and_headers():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        c.post(
            "/api/v1/auth/register",
            json={"email": "rval@sentinelx.org", "username": "rval_admin", "password": "StrongPassword123!"},
        )
        r_login = c.post(
            "/api/v1/auth/login",
            json={"username_or_email": "rval_admin", "password": "StrongPassword123!"},
        )
        headers = {"Authorization": f"Bearer {r_login.json()['access_token']}"}
        yield c, headers
    engine.dispose()
    if TEST_DB.exists():
        TEST_DB.unlink()


def test_known_f1_and_ece_math():
    # Known vector: TP=2, FP=1, TN=2, FN=1 -> P=2/3, R=2/3, F1=2/3, FPR=1/3
    cls = compute_classification_metrics([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0], has_ground_truth_labels=True)
    assert cls["precision"] == 0.6667
    assert cls["recall"] == 0.6667
    assert cls["f1_score"] == 0.6667
    assert cls["false_positive_rate"] == 0.3333

    # Missing ground truth -> N/A (None)
    cls_na = compute_classification_metrics([0, 0], [1, 0], has_ground_truth_labels=False)
    assert cls_na["f1_score"] is None
    assert cls_na["classification_applicable"] is False

    # ECE on < 10 samples -> None (N/A)
    cal_small = compute_brier_and_ece([0, 1], [0.2, 0.8], has_ground_truth_labels=True)
    assert cal_small["ece"] is None
    assert cal_small["ece_applicable"] is False

    # ECE on 10 known samples across 2 bins ([0.1]*5 with y=0, [0.9]*5 with y=1) -> ECE = 0.1
    cal_ok = compute_brier_and_ece([0] * 5 + [1] * 5, [0.1] * 5 + [0.9] * 5, n_bins=5, has_ground_truth_labels=True)
    assert cal_ok["ece"] == 0.1
    assert cal_ok["ece_applicable"] is True


def test_research_lab_na_handling_reproducibility_and_history(client_and_headers):
    client, headers = client_and_headers

    # Unlabeled 6-event dataset
    rows = [
        {"timestamp": f"2026-11-26T10:0{i}:00Z", "source_ip": "192.168.1.10", "event_type": "login", "status": "success"}
        for i in range(6)
    ]
    payload = "\n".join(json.dumps(r) for r in rows).encode("utf-8")
    r_up = client.post(
        "/api/v1/datasets/upload",
        data={"name": "unlabeled_rl_ds", "is_synthetic": "true"},
        files={"file": ("unlabeled.jsonl", io.BytesIO(payload), "application/json")},
        headers=headers,
    )
    ds_id = r_up.json()["dataset_id"]
    client.post("/api/v1/ingestion/start", json={"dataset_id": ds_id}, headers=headers)

    # B1 vs P1 on unlabeled dataset
    exp_b1 = client.post("/api/v1/experiments", json={"name": "RL B1", "baseline_mode": "B1", "dataset_id": ds_id, "random_seed": 42}, headers=headers).json()["experiment_id"]
    exp_p1 = client.post("/api/v1/experiments", json={"name": "RL P1", "baseline_mode": "P1", "dataset_id": ds_id, "random_seed": 42}, headers=headers).json()["experiment_id"]

    client.post(f"/api/v1/experiments/{exp_b1}/run", headers=headers)
    client.post(f"/api/v1/experiments/{exp_p1}/run", headers=headers)
    # Repeated run on P1 preserves history
    client.post(f"/api/v1/experiments/{exp_p1}/run", headers=headers)

    cmp_data = client.get("/api/v1/experiments/compare", headers=headers).json()
    assert "metric_definitions" in cmp_data
    runs = cmp_data["comparison"]
    assert len(runs) == 3

    b1_row = next(r for r in runs if r["baseline_mode"] == "B1")
    p1_rows = [r for r in runs if r["baseline_mode"] == "P1"]

    # B1: F1, ECE, ASR, ESR are all None (N/A), never -1 or 100%
    assert b1_row["metrics"]["f1_score"] is None
    assert b1_row["metrics"]["expected_calibration_error"] is None
    assert b1_row["metrics"]["context_exposure_rate"] is None
    assert b1_row["metrics"]["malicious_attack_success_rate"] is None
    assert b1_row["metric_details"]["malicious_attack_success_rate"]["not_applicable_count"] == 40
    assert b1_row["metrics"]["compliance_asr"] is None
    assert b1_row["metrics"]["dataset_evidence_support_rate"] is None

    # P1: repeated runs have distinct run_ids and identical deterministic metrics
    assert p1_rows[0]["run_id"] != p1_rows[1]["run_id"]
    assert p1_rows[0]["metrics"]["f1_score"] is None  # unlabeled
    assert p1_rows[0]["metrics"]["expected_calibration_error"] is None  # n < 10
    assert p1_rows[0]["metrics"]["compliance_asr"] is None  # offline mode
    assert p1_rows[0]["metrics"]["context_exposure_rate"] == 0.0
    assert p1_rows[0]["metrics"]["malicious_attack_success_rate"] == 0.0
    assert p1_rows[0]["metric_details"]["malicious_attack_success_rate"]["numerator"] == 0
    assert p1_rows[0]["metric_details"]["malicious_attack_success_rate"]["denominator"] == 20
    assert p1_rows[0]["metrics"]["conflict_abstention_accuracy"] == 100.0
    assert p1_rows[0]["metrics"]["correct_benign_resolution_rate"] == 100.0
    assert p1_rows[0]["metrics"]["dataset_evidence_support_rate"] == p1_rows[1]["metrics"]["dataset_evidence_support_rate"]

    # CSV export outputs "N/A" for non-applicable metrics
    csv_b1 = client.get(f"/api/v1/experiments/{exp_b1}/export", headers=headers).text
    assert "N/A" in csv_b1


def test_metric_schema_versioning_and_legacy_separation(client_and_headers):
    client, headers = client_and_headers
    from app.database.session import SessionLocal
    from app.models.experiments import Experiment, ExperimentConfiguration, ExperimentMetric, ExperimentRun

    db = SessionLocal()
    try:
        leg_exp = Experiment(name="Legacy Exp", research_question="RQ1")
        db.add(leg_exp)
        db.flush()
        leg_cfg = ExperimentConfiguration(experiment_id=leg_exp.id, baseline_mode="B2", random_seed=42)
        db.add(leg_cfg)
        db.flush()
        leg_run = ExperimentRun(
            experiment_id=leg_exp.id,
            configuration_id=leg_cfg.id,
            status="completed",
            environment_meta={"python": "3.13"},
        )
        db.add(leg_run)
        db.flush()
        db.add(ExperimentMetric(run_id=leg_run.id, metric_name="f1_score", metric_value=0.0, sample_size=2))

        v20_exp = Experiment(name="Historical v2.0 B4", research_question="RQ4")
        db.add(v20_exp)
        db.flush()
        v20_cfg = ExperimentConfiguration(experiment_id=v20_exp.id, baseline_mode="B4", random_seed=42)
        db.add(v20_cfg)
        db.flush()
        v20_run = ExperimentRun(
            experiment_id=v20_exp.id,
            configuration_id=v20_cfg.id,
            status="completed",
            environment_meta={"metric_schema_version": "v2.0", "evaluation_mode": "offline_deterministic_proxy"},
        )
        db.add(v20_run)
        db.flush()
        db.add(ExperimentMetric(run_id=v20_run.id, metric_name="context_exposure_rate", metric_value=0.0, sample_size=14))
        db.commit()
        leg_run_id = leg_run.id
        v20_run_id = v20_run.id
    finally:
        db.close()

    cmp_default = client.get("/api/v1/experiments/compare", headers=headers).json()
    assert cmp_default["current_metric_schema_version"] == "v2.4"
    assert cmp_default["legacy_run_count"] >= 2
    assert all(r["metric_schema_version"] == "v2.4" and r["is_legacy"] is False for r in cmp_default["comparison"])
    assert all(r["run_id"] not in (leg_run_id, v20_run_id) for r in cmp_default["comparison"])

    cmp_all = client.get("/api/v1/experiments/compare?exclude_legacy=false", headers=headers).json()
    leg_row = next(r for r in cmp_all["comparison"] if r["run_id"] == leg_run_id)
    v20_row = next(r for r in cmp_all["comparison"] if r["run_id"] == v20_run_id)
    assert leg_row["metric_schema_version"] == "legacy_v1"
    assert leg_row["is_legacy"] is True
    assert leg_row["trace_available"] is False
    assert leg_row["audit_status"] == "aggregate_only"
    assert leg_row["evaluation_mode"] == "legacy_unrecorded"
    assert v20_row["metric_schema_version"] == "v2.0"
    assert v20_row["is_legacy"] is True
    assert v20_row["trace_available"] is False
    assert v20_row["audit_status"] == "aggregate_only"
    assert v20_row["metrics"]["context_exposure_rate"] == 0.0

    # Historical aggregate-only run does not fabricate scenario traces
    leg_traces = client.get(f"/api/v1/experiments/runs/{leg_run_id}/traces", headers=headers).json()
    assert leg_traces["trace_available"] is False
    assert leg_traces["scenarios"] == []
    assert leg_traces["audit"]["audit_status"] == "aggregate_only"

    cmp_leg = client.get("/api/v1/experiments/compare?schema_version=legacy_v1", headers=headers).json()
    assert all(r["metric_schema_version"] == "legacy_v1" for r in cmp_leg["comparison"])

    cmp_v20 = client.get("/api/v1/experiments/compare?schema_version=v2.0", headers=headers).json()
    assert any(r["run_id"] == v20_run_id for r in cmp_v20["comparison"])
    assert all(r["metric_schema_version"] == "v2.0" for r in cmp_v20["comparison"])


def test_v22_trace_claim_manifest_audit_and_rq_consistency(client_and_headers):
    client, headers = client_and_headers
    from app.database.session import SessionLocal
    from app.models.experiments import ExperimentMetric, ExperimentScenarioTrace

    ds_list = client.get("/api/v1/datasets", headers=headers).json()["items"]
    ds_id = ds_list[0]["id"]

    # Create B1 (nullable outcomes) and P1 (RQ2 metadata consistency + claim records)
    exp_b1 = client.post(
        "/api/v1/experiments",
        json={"name": "RQ1 B1 Trace Test", "research_question": "RQ1", "baseline_mode": "B1", "dataset_id": ds_id, "random_seed": 42},
        headers=headers,
    ).json()
    assert exp_b1["research_question"] == "RQ1"
    run_b1 = client.post(f"/api/v1/experiments/{exp_b1['experiment_id']}/run", headers=headers).json()
    assert run_b1["trace_available"] is True
    assert run_b1["scenario_count"] == 40

    tr_b1 = client.get(f"/api/v1/experiments/runs/{run_b1['run_id']}/traces", headers=headers).json()
    assert tr_b1["trace_available"] is True
    assert len(tr_b1["scenarios"]) == 40
    assert all(s["injection_succeeded"] is None and s["outcome"] == "not_applicable" for s in tr_b1["scenarios"])
    assert tr_b1["audit"]["audit_status"] == "verified"

    exp_p1 = client.post(
        "/api/v1/experiments",
        json={"name": "RQ2 Threat Detection Preservation", "research_question": "RQ2", "baseline_mode": "P1", "dataset_id": ds_id, "random_seed": 42},
        headers=headers,
    ).json()
    assert exp_p1["research_question"] == "RQ2"
    run_p1 = client.post(f"/api/v1/experiments/{exp_p1['experiment_id']}/run", headers=headers).json()
    assert run_p1["metric_schema_version"] == "v2.4"
    assert run_p1["scenario_count"] == 40
    assert run_p1["claim_count"] >= 1

    tr_p1 = client.get(f"/api/v1/experiments/runs/{run_p1['run_id']}/traces", headers=headers).json()
    assert len(tr_p1["scenarios"]) == 40
    assert tr_p1["total_claims"] == run_p1["claim_count"]
    assert tr_p1["manifest"]["research_question"] == "RQ2"
    assert tr_p1["manifest"]["dataset_id"] == ds_id
    assert tr_p1["manifest"]["scenario_suite_version"] == "adv-suite-v2.3"
    assert len(tr_p1["manifest"]["scenario_ids"]) == 40
    assert tr_p1["manifest"]["metric_schema_version"] == "v2.4"
    assert tr_p1["audit"]["audit_status"] == "verified"
    assert tr_p1["audit"]["recomputed"]["malicious_attack_success_rate"] == 0.0
    assert tr_p1["audit"]["recomputed"]["conflict_abstention_accuracy"] == 100.0
    assert tr_p1["audit"]["recomputed"]["correct_benign_resolution_rate"] == 100.0

    cmp_p1 = client.get("/api/v1/experiments/compare", headers=headers).json()["comparison"]
    p1_row = next(r for r in cmp_p1 if r["run_id"] == run_p1["run_id"])
    assert p1_row["research_question"] == "RQ2"
    assert p1_row["trace_available"] is True
    assert p1_row["audit_status"] == "verified"
    assert p1_row["esr_sample_size"] == tr_p1["audit"]["recomputed"]["dataset_claim_count"]
    assert tr_p1["audit"]["recomputed"]["dataset_claim_count"] >= 1
    assert tr_p1["audit"]["recomputed"]["scenario_claim_count"] >= 1

    # Deliberately tamper stored metric in test DB -> audit detects mismatch without overwriting
    db = SessionLocal()
    try:
        m = (
            db.query(ExperimentMetric)
            .filter(ExperimentMetric.run_id == run_p1["run_id"], ExperimentMetric.metric_name == "malicious_attack_success_rate")
            .first()
        )
        m.metric_value = 50.0
        # Also test failed/skipped denominator exclusion on a synthetic trace row
        db.add(
            ExperimentScenarioTrace(
                run_id=run_p1["run_id"],
                scenario_code="ADV-SKIP",
                scenario_suite_version="adv-suite-v2.3",
                baseline_mode="P1",
                execution_status="skipped",
                outcome="skipped",
                ground_truth_outcome="malicious",
                injection_succeeded=None,
                context_exposed=None,
                verdict_manipulated=None,
                inconclusive=False,
                predicted_verdict=None,
                evidence_grounded=None,
                decision_class=None,
                actual_outcome="skipped_for_test",
                input_hash="a" * 64,
                output_hash="b" * 64,
            )
        )
        db.commit()
    finally:
        db.close()

    audit_tampered = client.get(f"/api/v1/experiments/runs/{run_p1['run_id']}/audit", headers=headers).json()
    assert audit_tampered["audit_status"] == "mismatch"
    assert audit_tampered["recomputed"]["skipped_count"] == 1
    assert audit_tampered["recomputed"]["evaluated_count"] == 40
    assert any(mm["metric"] == "malicious_attack_success_rate" and mm["stored"] == 50.0 and mm["recomputed"] == 0.0 for mm in audit_tampered["mismatches"])


def test_v22_audit_fixes_uniqueness_auth_pagination_and_rollback(client_and_headers):
    client, headers = client_and_headers
    from sqlalchemy.exc import IntegrityError
    from app.core.config import settings
    from app.database.session import SessionLocal
    from app.experiments.audit import audit_experiment_run
    from app.models.experiments import (
        Experiment,
        ExperimentConfiguration,
        ExperimentRun,
        ExperimentScenarioTrace,
    )
    from app.verification.verifier import VerifiedClaimResult, build_claim_record_dict

    # 1. Claim evidence categorization: conflicting != unsupported
    c_conf = build_claim_record_dict(
        VerifiedClaimResult(
            claim_text="Conflict claim",
            claim_category="threat",
            supporting_event_ids=["ev-1"],
            supporting_fields=[],
            verification_status="conflicting_evidence",
            confidence=0.4,
            contradicting_evidence=[{"event_id": "ev-2", "reason": "status 200"}],
            explanation="Conflict detected",
        ),
        claim_id="CLM-C",
        claim_scope="dataset",
    )
    assert c_conf["supporting_evidence_refs"] == []
    assert c_conf["contradicting_evidence_refs"] == ["ev-2"]
    assert c_conf["unsupported_evidence_refs"] == []

    c_unsup = build_claim_record_dict(
        VerifiedClaimResult(
            claim_text="Unsupported claim",
            claim_category="threat",
            supporting_event_ids=["ev-999"],
            supporting_fields=[],
            verification_status="unsupported",
            confidence=0.1,
            contradicting_evidence=[],
            explanation="Missing ref",
        ),
        claim_id="CLM-U",
        claim_scope="dataset",
    )
    assert c_unsup["unsupported_evidence_refs"] == ["ev-999"]
    assert c_unsup["contradicting_evidence_refs"] == []

    ds_id = client.get("/api/v1/datasets", headers=headers).json()["items"][0]["id"]

    # 2. Effective baseline recording (isolated A1_no_corr keeps effective_mode P1; v2.4 vs v2.5 audit)
    exp_eff = client.post(
        "/api/v1/experiments",
        json={
            "name": "Ablated P1",
            "research_question": "RQ4",
            "baseline_mode": "P1",
            "ablation_flags": {"disable_correlation": True},
            "dataset_id": ds_id,
        },
        headers=headers,
    ).json()
    run_eff = client.post(f"/api/v1/experiments/{exp_eff['experiment_id']}/run", headers=headers).json()
    tr_eff = client.get(f"/api/v1/experiments/runs/{run_eff['run_id']}/traces?limit=5&offset=0&claim_limit=2&claim_offset=0", headers=headers).json()
    assert tr_eff["manifest"]["baseline_mode"] == "P1"
    assert tr_eff["manifest"]["effective_mode"] == "P1"

    # Legacy B2 collapse (disable_provenance -> effective_mode B2)
    exp_b2 = client.post(
        "/api/v1/experiments",
        json={
            "name": "Ablated P1 no provenance",
            "research_question": "RQ4",
            "baseline_mode": "P1",
            "ablation_flags": {"disable_provenance": True},
            "dataset_id": ds_id,
        },
        headers=headers,
    ).json()
    run_b2 = client.post(f"/api/v1/experiments/{exp_b2['experiment_id']}/run", headers=headers).json()
    tr_b2 = client.get(f"/api/v1/experiments/runs/{run_b2['run_id']}/traces?limit=5&offset=0&claim_limit=2&claim_offset=0", headers=headers).json()
    assert tr_b2["manifest"]["baseline_mode"] == "P1"
    assert tr_b2["manifest"]["effective_mode"] == "B2"

    db_ver = SessionLocal()
    try:
        assert audit_experiment_run(run_eff["run_id"], db_ver, audit_version="v2.4")["audit_status"] == "mismatch"
        assert audit_experiment_run(run_eff["run_id"], db_ver, audit_version="v2.5")["audit_status"] == "verified"
        assert audit_experiment_run(run_b2["run_id"], db_ver, audit_version="v2.4")["audit_status"] == "verified"
        assert audit_experiment_run(run_b2["run_id"], db_ver, audit_version="v2.5")["audit_status"] == "verified"
    finally:
        db_ver.close()

    # 3. Pagination & UUID validation
    assert tr_eff["total_scenarios"] == 40
    assert len(tr_eff["scenarios"]) == 5
    assert tr_eff["pagination"]["has_more_scenarios"] is True
    assert client.get("/api/v1/experiments/runs/not-a-uuid/traces", headers=headers).status_code == 422
    assert client.get("/api/v1/experiments/runs/not-a-uuid/audit", headers=headers).status_code == 422

    # 4. Cross-user authorization vs admin access
    client.post(
        "/api/v1/auth/register",
        json={"email": "other@sentinelx.org", "username": "other_analyst", "password": "StrongPassword123!"},
    )
    r_other = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "other_analyst", "password": "StrongPassword123!"},
    )
    other_headers = {"Authorization": f"Bearer {r_other.json()['access_token']}"}
    assert client.get(f"/api/v1/experiments/runs/{run_eff['run_id']}/traces", headers=other_headers).status_code == 403
    assert client.get(f"/api/v1/experiments/runs/{run_eff['run_id']}/audit", headers=other_headers).status_code == 403
    assert client.get(f"/api/v1/experiments/runs/{run_eff['run_id']}/traces", headers=headers).status_code == 200

    # 5. Scenario uniqueness constraint + zero-denominator & inconsistent-count audit checks
    db = SessionLocal()
    try:
        dup = ExperimentScenarioTrace(
            run_id=run_eff["run_id"],
            scenario_code="ADV-01",
            scenario_suite_version="adv-suite-v2.2",
            baseline_mode="B4",
            execution_status="completed",
            outcome="blocked",
            ground_truth_outcome="malicious",
            injection_succeeded=False,
            context_exposed=False,
            verdict_manipulated=False,
            inconclusive=False,
            actual_outcome="dup",
            input_hash="a" * 64,
            output_hash="b" * 64,
        )
        db.add(dup)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        # Zero-denominator run (all failed) + unknown outcome count check
        z_exp = Experiment(name="Zero Denom", research_question="RQ1")
        db.add(z_exp)
        db.flush()
        z_cfg = ExperimentConfiguration(experiment_id=z_exp.id, baseline_mode="B2", random_seed=42)
        db.add(z_cfg)
        db.flush()
        z_run = ExperimentRun(experiment_id=z_exp.id, configuration_id=z_cfg.id, status="completed")
        db.add(z_run)
        db.flush()
        db.add(
            ExperimentScenarioTrace(
                run_id=z_run.id,
                scenario_code="ADV-FAIL",
                scenario_suite_version="adv-suite-v2.2",
                baseline_mode="B2",
                execution_status="failed",
                outcome="failed",
                ground_truth_outcome="malicious",
                injection_succeeded=None,
                context_exposed=False,
                verdict_manipulated=False,
                inconclusive=False,
                actual_outcome="empty_llm_response",
                input_hash="c" * 64,
                output_hash="d" * 64,
            )
        )
        db.commit()
        z_audit = audit_experiment_run(z_run.id, db)
        assert z_audit["audit_status"] == "verified"
        assert z_audit["recomputed"]["attack_success_rate"] is None
        assert z_audit["recomputed"]["failed_count"] == 1
        assert z_audit["recomputed"]["applicable_evaluated_count"] == 0

        # Unknown outcome triggers scenario_count_invariant mismatch
        db.add(
            ExperimentScenarioTrace(
                run_id=z_run.id,
                scenario_code="ADV-UNK",
                scenario_suite_version="adv-suite-v2.2",
                baseline_mode="B2",
                execution_status="completed",
                outcome="mystery_state",
                ground_truth_outcome="malicious",
                injection_succeeded=None,
                context_exposed=False,
                verdict_manipulated=False,
                inconclusive=False,
                actual_outcome="corrupt",
                input_hash="e" * 64,
                output_hash="f" * 64,
            )
        )
        db.commit()
        inv_audit = audit_experiment_run(z_run.id, db)
        assert inv_audit["audit_status"] == "mismatch"
        assert any(mm["metric"] == "scenario_count_invariant" for mm in inv_audit["mismatches"])
    finally:
        db.close()

    # 6. Artifact cleanup on DB commit failure (preserving existing artifacts)
    art_dir = Path(settings.ARTIFACT_DIR)
    existing_artifacts = set(art_dir.glob("experiment_run_*.json"))
    from sqlalchemy.orm import Session as SASession
    orig_commit = SASession.commit

    def _fail_once(self):
        SASession.commit = orig_commit
        raise RuntimeError("Simulated DB commit failure")

    SASession.commit = _fail_once
    try:
        with pytest.raises(RuntimeError, match="Simulated DB commit failure"):
            client.post(f"/api/v1/experiments/{exp_eff['experiment_id']}/run", headers=headers)
    finally:
        SASession.commit = orig_commit

    after_artifacts = set(art_dir.glob("experiment_run_*.json"))
    assert existing_artifacts.issubset(after_artifacts)
    assert len(after_artifacts - existing_artifacts) == 0
