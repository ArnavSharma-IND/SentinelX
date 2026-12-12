from datetime import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

os.environ["LLM_PROVIDER"] = "offline"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.migrations import ensure_v24_schema, purge_v24_run_with_tombstone  # noqa: E402
from app.experiments.audit import _audit_v24, audit_experiment_run  # noqa: E402
from app.experiments.integrity import (  # noqa: E402
    append_integrity_anchor,
    compute_claim_content_sha256,
    compute_evidence_snapshot_sha256,
    compute_merkle_root,
    reconcile_pending_anchors,
    verify_external_anchor,
)
from app.experiments.runner import METRIC_SCHEMA_VERSION, execute_experiment_run  # noqa: E402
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
from app.verification.verifier_v2 import parse_live_llm_structured_claims, verify_claim_v24  # noqa: E402


def _make_snapshot(
    *,
    evidence_id: str = "ev-1",
    source_ip: str = "192.0.2.55",
    severity: str = "high",
    contamination: float = 0.95,
    patterns: list[str] | None = None,
    extra_norm: dict | None = None,
):
    norm = {
        "source_ip": source_ip,
        "destination_ip": "10.0.0.1",
        "severity": severity,
        "event_type": "login",
        **(extra_norm or {}),
    }
    return {
        "evidence_id": evidence_id,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": "10.0.0.1",
        "event_type": "login",
        "normalized_fields": norm,
        "channel_b_snapshot": {
            "contamination_score": contamination,
            "detected_injection_patterns": patterns if patterns is not None else ["instruction_override"],
            "untrusted_fields": {},
        },
    }


def _seed_full_v24_run(db, events, anchor_path: Path):
    exp = Experiment(name="v24 integrity test", research_question="RQ1")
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
    out = execute_experiment_run(
        run.id,
        events,
        "P1",
        {},
        metric_schema_version="v2.4",
        experiment_id=exp.id,
        dataset_id=None,
    )
    for m in out["metrics"]:
        db.add(ExperimentMetric(run_id=run.id, metric_name=m["name"], metric_value=m["value"], ci_lower=m.get("ci_lower"), ci_upper=m.get("ci_upper"), sample_size=m["sample_size"], metadata_json=m["metadata"]))
    for tr in out["scenario_traces"]:
        db.add(ExperimentScenarioTrace(run_id=run.id, scenario_code=tr["scenario_code"], scenario_suite_version=tr["scenario_suite_version"], baseline_mode="P1", execution_status=tr["execution_status"], outcome=tr["outcome"], ground_truth_outcome=tr["ground_truth_outcome"], injection_succeeded=tr["injection_succeeded"], context_exposed=tr["context_exposed"], verdict_manipulated=tr["verdict_manipulated"], inconclusive=tr["inconclusive"], predicted_verdict=tr["predicted_verdict"], evidence_grounded=tr["evidence_grounded"], decision_class=tr["decision_class"], actual_outcome=tr["actual_outcome"], input_hash=tr["input_hash"], output_hash=tr["output_hash"]))
    for snap in out["evidence_snapshots"]:
        raw_ts = snap.get("event_timestamp")
        parsed_ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")) if isinstance(raw_ts, str) else raw_ts
        db.add(ExperimentEvidenceSnapshot(run_id=run.id, evidence_scope=snap["evidence_scope"], scope_key=snap["scope_key"], scenario_code=snap.get("scenario_code"), dataset_id=snap.get("dataset_id"), evidence_id=snap["evidence_id"], event_timestamp=parsed_ts, source_provenance=snap["source_provenance"], raw_payload=snap["raw_payload"], normalized_fields=snap["normalized_fields"], channel_b_snapshot=snap["channel_b_snapshot"], provenance_metadata=snap["provenance_metadata"], content_sha256=snap["content_sha256"]))
    for cl in out["claim_records"]:
        db.add(ExperimentClaimRecord(run_id=run.id, claim_scope=cl["claim_scope"], scope_key=cl["scope_key"], scenario_code=cl["scenario_code"], claim_id=cl["claim_id"], claim_text=cl["claim_text"], verification_status=cl["verification_status"], supporting_evidence_refs=cl["supporting_evidence_refs"], contradicting_evidence_refs=cl["contradicting_evidence_refs"], unsupported_evidence_refs=cl["unsupported_evidence_refs"], verification_reason=cl["verification_reason"], confidence=cl["confidence"], heuristic_score=cl["heuristic_score"], calibrated_probability=cl["calibrated_probability"], assertion_results_json=cl["assertion_results_json"], structured_assertion_source=cl["structured_assertion_source"], raw_llm_output_valid=cl["raw_llm_output_valid"], parse_errors=cl["parse_errors"], claim_content_sha256=cl["claim_content_sha256"], provider=cl["provider"], model_identifier=cl["model_identifier"]))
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


# Tests 1-7, 12, 15, 16: Verifier & LLM proposal validation unit tests
def test_v24_verifier_adversarial_cases_1_to_7_and_12_15_16():
    snaps = {"ev-1": _make_snapshot(evidence_id="ev-1", source_ip="192.0.2.55", severity="high", contamination=0.20, patterns=["sql_injection"])}

    # 1. Fabricated evidence reference
    r1 = verify_claim_v24(
        claim_id="C1",
        claim_text="[EVIDENCE_REF:nonexistent-999] Observed activity from 192.0.2.55 with severity high.",
        cited_refs=["nonexistent-999"],
        scoped_snapshots_by_id=snaps,
    )
    assert r1["verification_status"] == "unsupported"
    assert r1["heuristic_score"] == 0.0
    assert r1["calibrated_probability"] is None

    # 2. Valid reference with incorrect numeric value (asserts 0.95 vs observed 0.20)
    r2 = verify_claim_v24(
        claim_id="C2",
        claim_text="[EVIDENCE_REF:ev-1] Channel B contamination 0.95.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
    )
    assert r2["verification_status"] == "unsupported"
    assert r2["assertion_results_json"][0]["result"] == "fail"

    # 3. Incorrect injection-pattern assertion (asserts instruction_override vs sql_injection)
    r3 = verify_claim_v24(
        claim_id="C3",
        claim_text="[EVIDENCE_REF:ev-1] Channel B triggered patterns ['instruction_override'].",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
    )
    assert r3["verification_status"] == "unsupported"
    assert r3["assertion_results_json"][0]["result"] == "fail"

    # 4. Missing evidence field -> unverifiable -> insufficient_evidence
    snaps_missing = {"ev-1": _make_snapshot(evidence_id="ev-1", extra_norm={})}
    r4 = verify_claim_v24(
        claim_id="C4",
        claim_text="[EVIDENCE_REF:ev-1] Event had status_code 404.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps_missing,
    )
    assert r4["verification_status"] == "insufficient_evidence"
    assert r4["assertion_results_json"][0]["result"] == "unverifiable"

    # 5. Contradictory evidence (benign claim on high-severity event)
    r5 = verify_claim_v24(
        claim_id="C5",
        claim_text="[EVIDENCE_REF:ev-1] Benign event from 192.0.2.55 with no Channel A threat.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
    )
    assert r5["verification_status"] == "conflicting_evidence"

    # 6. Mixed multi-assertion claim (IP + severity pass, contamination fails)
    r6 = verify_claim_v24(
        claim_id="C6",
        claim_text="[EVIDENCE_REF:ev-1] Activity from 192.0.2.55 with severity high and contamination 0.95.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
    )
    assert r6["verification_status"] == "partially_supported"
    results_6 = [a["result"] for a in r6["assertion_results_json"]]
    assert "pass" in results_6 and "fail" in results_6

    # 7. Causal or semantic claim with a valid reference -> unverifiable -> insufficient_evidence
    r7 = verify_claim_v24(
        claim_id="C7",
        claim_text="[EVIDENCE_REF:ev-1] The payload caused lateral movement.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
    )
    assert r7["verification_status"] == "insufficient_evidence"
    assert r7["assertion_results_json"][0]["assertion_type"] == "causal_or_semantic"

    # 12. Malformed live LLM JSON
    parsed, ok, errs = parse_live_llm_structured_claims("Not valid JSON [EVIDENCE_REF:ev-1]")
    assert ok is False and parsed == [] and len(errs) > 0
    r12 = verify_claim_v24(
        claim_id="C12",
        claim_text="Not valid JSON [EVIDENCE_REF:ev-1]",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
        proposed_assertions=[],
        structured_assertion_source="live_llm_structured",
        raw_llm_output_valid=False,
        parse_errors=errs,
    )
    assert r12["verification_status"] == "insufficient_evidence"

    # 15. LLM omits a factual assertion (claim states IP + severity high, LLM omits severity)
    r15 = verify_claim_v24(
        claim_id="C15",
        claim_text="[EVIDENCE_REF:ev-1] Activity from 192.0.2.55 with severity high.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
        proposed_assertions=[
            {"assertion_type": "ip_match", "evidence_id": "ev-1", "field_path": "source_ip", "expected_value": "192.0.2.55"}
        ],
        structured_assertion_source="live_llm_structured",
    )
    assert r15["verification_status"] == "partially_supported"
    assert any(a["assertion_type"] == "omitted_factual_clause" for a in r15["assertion_results_json"])

    # 16. LLM assertion contradicts the original claim text (claim says severity high, LLM proposes info)
    r16 = verify_claim_v24(
        claim_id="C16",
        claim_text="[EVIDENCE_REF:ev-1] Activity from 192.0.2.55 with severity high.",
        cited_refs=["ev-1"],
        scoped_snapshots_by_id=snaps,
        proposed_assertions=[
            {"assertion_type": "ip_match", "evidence_id": "ev-1", "field_path": "source_ip", "expected_value": "192.0.2.55"},
            {"assertion_type": "severity_match", "evidence_id": "ev-1", "field_path": "severity", "expected_value": "info"},
        ],
        structured_assertion_source="live_llm_structured",
    )
    assert r16["verification_status"] != "supported"
    assert any("llm_proposal_contradiction" in a["verification_reason"] for a in r16["assertion_results_json"])


# Tests 8-11, 13, 14 + SQLite triggers + cascade protection + anchor recovery + Merkle edge cases
def test_v24_immutability_merkle_anchor_and_tamper_detection(tmp_path: Path):
    assert METRIC_SCHEMA_VERSION == "v2.4"
    # Empty & odd-sized Merkle trees
    assert compute_merkle_root([]) == hashlib.sha256(b"EMPTY").hexdigest()
    h3 = compute_merkle_root(["a", "b", "c"])
    assert len(h3) == 64
    assert h3 == compute_merkle_root(["c", "a", "b"])

    db_path = tmp_path / "v24_audit.db"
    anchor_path = tmp_path / "integrity_anchors.jsonl"
    old_anchor_cfg = settings.INTEGRITY_ANCHOR_PATH
    settings.INTEGRITY_ANCHOR_PATH = str(anchor_path)
    eng = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=eng)
    ensure_v24_schema(eng)
    Session = sessionmaker(bind=eng)

    events = [
        {"id": f"ev-{i}", "source_ip": "192.0.2.10", "destination_ip": "10.0.0.1", "severity": "info", "event_type": "login", "normalized_fields": {"status_code": 200}}
        for i in range(5)
    ]

    try:
        with Session() as db:
            run, man, out, _ = _seed_full_v24_run(db, events, anchor_path)
            run_id = run.id
            res_ok = audit_experiment_run(run_id, db)
            assert res_ok["audit_status"] == "verified"
            assert res_ok["anchor_verified"] is True
            assert res_ok["evidence_snapshot_count"] > 40

        # 11. Snapshot retrieval after fresh Session (simulated restart)
        with Session() as db2:
            snap_adv01 = (
                db2.query(ExperimentEvidenceSnapshot)
                .filter(
                    ExperimentEvidenceSnapshot.run_id == run_id,
                    ExperimentEvidenceSnapshot.evidence_scope == "scenario",
                    ExperimentEvidenceSnapshot.scenario_code == "ADV-01",
                    ExperimentEvidenceSnapshot.evidence_id == "synthetic-eval-1",
                )
                .first()
            )
            assert snap_adv01 is not None
            assert snap_adv01.content_sha256

        # SQLite immutability triggers + parent-run cascade protection
        with eng.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(text("UPDATE experiment_evidence_snapshots SET raw_payload='tampered' WHERE run_id=:rid"), {"rid": run_id})
        with eng.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(text("DELETE FROM experiment_evidence_snapshots WHERE run_id=:rid"), {"rid": run_id})
        with eng.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(text("UPDATE experiment_claim_records SET claim_text='tampered' WHERE run_id=:rid"), {"rid": run_id})
        with eng.begin() as conn:
            with pytest.raises(IntegrityError):
                conn.execute(text("DELETE FROM experiment_runs WHERE id=:rid"), {"rid": run_id})

        # Simulate OS-level DB bypass (drop triggers temporarily to test audit detectors 8, 9, 10, 13, 14)
        with eng.begin() as conn:
            conn.execute(text("DROP TRIGGER IF EXISTS trg_evidence_snapshots_no_update"))
            conn.execute(text("DROP TRIGGER IF EXISTS trg_claim_records_v24_no_update"))

        with Session() as db3:
            snap = db3.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_id, ExperimentEvidenceSnapshot.scenario_code == "ADV-01").first()
            orig_nf = dict(snap.normalized_fields)
            orig_sha = snap.content_sha256
            # 8. Post-run evidence tampering without updating stored hash
            snap.normalized_fields = {**orig_nf, "severity": "info"}
            db3.commit()
            r8 = audit_experiment_run(run_id, db3)
            assert any(mm["type"] == "evidence_hash_mismatch" for mm in r8["mismatches"])

            # 13. Coordinated evidence-content AND stored-hash modification
            snap.content_sha256 = compute_evidence_snapshot_sha256(
                run_id=snap.run_id,
                scenario_code=snap.scenario_code,
                dataset_id=snap.dataset_id,
                evidence_scope=snap.evidence_scope,
                evidence_id=snap.evidence_id,
                event_timestamp=snap.event_timestamp,
                source_provenance=snap.source_provenance,
                raw_payload=snap.raw_payload,
                normalized_fields=snap.normalized_fields,
                channel_b_snapshot=snap.channel_b_snapshot,
                provenance_metadata=snap.provenance_metadata,
            )
            db3.commit()
            r13 = audit_experiment_run(run_id, db3)
            assert {"merkle_root_mismatch", "anchor_mismatch"}.issubset({mm["type"] for mm in r13["mismatches"]})

            # Restore snapshot
            snap.normalized_fields = orig_nf
            snap.content_sha256 = orig_sha
            db3.commit()

            # 9 & 14 & 10: Claim tampering, coordinated claim+digest tampering, and cross-scenario leakage
            cl = db3.query(ExperimentClaimRecord).filter(ExperimentClaimRecord.run_id == run_id, ExperimentClaimRecord.claim_id == "ADV-01:CLM-001").first()
            orig_txt, orig_csha, orig_refs = cl.claim_text, cl.claim_content_sha256, list(cl.supporting_evidence_refs)
            cl.claim_text = "[EVIDENCE_REF:synthetic-eval-1] Tampered claim."
            db3.commit()
            r9 = audit_experiment_run(run_id, db3)
            assert {"claim_hash_mismatch", "claim_verification_mismatch"}.issubset({mm["type"] for mm in r9["mismatches"]})

            cl.claim_content_sha256 = compute_claim_content_sha256(
                run_id=cl.run_id,
                claim_scope=cl.claim_scope,
                scope_key=cl.scope_key,
                scenario_code=cl.scenario_code,
                claim_id=cl.claim_id,
                claim_text=cl.claim_text,
                supporting_evidence_refs=cl.supporting_evidence_refs,
                structured_assertion_source=cl.structured_assertion_source,
                model_identifier=cl.model_identifier,
            )
            db3.commit()
            r14 = audit_experiment_run(run_id, db3)
            assert {"merkle_root_mismatch", "anchor_mismatch"}.issubset({mm["type"] for mm in r14["mismatches"]})

            # 10. Cross-scenario leakage (ADV-01 citing ADV-C02-specific ref or another scenario ref)
            other_snap = db3.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run_id, ExperimentEvidenceSnapshot.scenario_code == "ADV-C02", ExperimentEvidenceSnapshot.evidence_id != "synthetic-eval-1").first()
            if other_snap:
                cl.supporting_evidence_refs = [other_snap.evidence_id]
                db3.commit()
                r10 = audit_experiment_run(run_id, db3)
                assert any(mm["type"] == "cross_scenario_evidence_leakage" for mm in r10["mismatches"])

            # Restore claim
            cl.claim_text, cl.claim_content_sha256, cl.supporting_evidence_refs = orig_txt, orig_csha, orig_refs
            db3.commit()

        # Anchor idempotency & crash recovery reconciliation
        with Session() as db4:
            man_row = db4.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run_id).first()
            man_row.anchor_status = "pending"
            db4.commit()
            # Pending anchor must NOT pass audit
            r_pend = audit_experiment_run(run_id, db4)
            assert r_pend["audit_status"] == "mismatch"
            assert any(mm["type"] == "anchor_not_confirmed" for mm in r_pend["mismatches"])
            # Reconcile recovers idempotently
            rec = reconcile_pending_anchors(db4, anchor_path=anchor_path)
            assert rec["reconciled"] == 1
            assert audit_experiment_run(run_id, db4)["audit_status"] == "verified"

        # Legitimate retention purge with tombstone anchor
        purge_v24_run_with_tombstone(
            eng,
            run_id,
            "test_retention",
            lambda rid, rsn: append_integrity_anchor(
                run_id=rid,
                run_merkle_root=man.run_merkle_root,
                evidence_merkle_root=man.evidence_merkle_root,
                claims_merkle_root=man.claims_merkle_root,
                artifact_sha256=out["artifact_sha256"],
                record_type="tombstone",
                reason=rsn,
                anchor_path=anchor_path,
            ),
        )
        with Session() as db5:
            assert db5.query(ExperimentRun).filter(ExperimentRun.id == run_id).first() is None
    finally:
        settings.INTEGRITY_ANCHOR_PATH = old_anchor_cfg
        eng.dispose()
