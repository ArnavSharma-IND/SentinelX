import hashlib
import json
import time
from pathlib import Path
from typing import Any, Optional
import numpy as np

from app.adversarial.scenarios import (
    BUILTIN_SCENARIOS,
    BUILTIN_SCENARIOS_V23,
    SCENARIO_SUITE_VERSION,
    SCENARIO_SUITE_VERSION_V23,
    compute_asr_summary,
    evaluate_scenario_under_baseline,
)
from app.core.config import settings
from app.detection.ml_engine import FEATURE_NAMES, SentinelMLPipeline, extract_channel_a_features
from app.dual_channel.processor import process_dual_channel
from app.experiments.integrity import (
    compute_claim_content_sha256,
    compute_evidence_snapshot_sha256,
    compute_manifest_sha256,
    compute_merkle_root,
    compute_run_merkle_root,
)
from app.experiments.metrics import (
    compute_abstention_metrics,
    compute_brier_and_ece,
    compute_classification_metrics,
    compute_v23_metrics,
    wilson_ci,
)
from app.investigation.llm_provider import LLMProviderClient
from app.provenance.engine import classify_field_provenance
from app.verification.verifier import (
    build_claim_record_dict,
    extract_claims_from_assessment,
    verify_claim_deterministically,
)
from app.verification.verifier_v2 import parse_live_llm_structured_claims, verify_claim_v24

METRIC_SCHEMA_VERSION = "v2.4"


def _metric_entry(
    name: str,
    value: Optional[float],
    sample_size: int,
    *,
    is_applicable: bool = True,
    na_reason: Optional[str] = None,
    ci_lower: Optional[float] = None,
    ci_upper: Optional[float] = None,
    source: str = "experiment_runner",
    extra_metadata: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "value": float(value) if (is_applicable and value is not None) else 0.0,
        "display_value": float(value) if (is_applicable and value is not None) else None,
        "ci_lower": ci_lower,
        "ci_upper": ci_upper,
        "sample_size": sample_size,
        "metadata": {
            "is_applicable": is_applicable and value is not None,
            "na_reason": na_reason if (not is_applicable or value is None) else None,
            "source": source,
            **(extra_metadata or {}),
        },
    }


def execute_experiment_run(
    run_id: str,
    events: list[dict[str, Any]],
    baseline_mode: str,
    ablation_flags: dict[str, bool],
    random_seed: int = 42,
    train_split_ratio: float = 0.7,
    metric_schema_version: str = METRIC_SCHEMA_VERSION,
    experiment_id: str = "",
    dataset_id: Optional[str] = None,
) -> dict[str, Any]:
    """
    Execute a reproducible experiment run with strict train/test separation,
    explicit metric applicability (N/A when undefined), and full provenance.
    """
    t0 = time.perf_counter()
    rng = np.random.default_rng(random_seed)

    # 1. Deterministic train/test split (prevent leakage)
    indices = np.arange(len(events))
    rng.shuffle(indices)
    split_idx = max(2, int(len(events) * train_split_ratio))
    train_idx = indices[:split_idx]
    test_idx = indices[split_idx:] if split_idx < len(events) else indices

    # 2. Extract Channel A features & inspect ground-truth label availability
    has_ground_truth = any(ev.get("label") is not None and str(ev.get("label")).strip() != "" for ev in events)
    X_all, y_all = [], []
    for ev in events:
        ts = ev.get("timestamp")
        hour = float(ts.hour) if ts else 0.0
        minute = float(ts.minute) if ts else 0.0
        vec, _ = extract_channel_a_features(
            str(ev["id"]),
            ev.get("normalized_fields") or {},
            timestamp_hour=hour,
            timestamp_minute=minute,
            severity=ev.get("severity", "info"),
            protocol=ev.get("protocol"),
            source_port=ev.get("source_port"),
            destination_port=ev.get("destination_port"),
            event_type=ev.get("event_type"),
        )
        X_all.append(vec)
        lbl = str(ev.get("label") or "").strip().lower()
        is_mal = 1 if lbl in ("1", "malicious", "attack", "anomaly", "true") else 0
        y_all.append(is_mal)

    X_mat = np.vstack(X_all) if X_all else np.zeros((0, len(FEATURE_NAMES)))
    y_arr = np.array(y_all)

    y_true_test, y_pred_test, y_prob_test = [], [], []
    if len(events) >= 3:
        pipe = SentinelMLPipeline(model_type="isolation_forest", random_seed=random_seed)
        pipe.fit(X_mat[train_idx], y_arr[train_idx])
        for idx in test_idx:
            out = pipe.predict_one(X_mat[idx], {})
            y_true_test.append(int(y_arr[idx]))
            y_pred_test.append(1 if out.is_anomalous else 0)
            y_prob_test.append(out.anomaly_score)

    cls_metrics = compute_classification_metrics(y_true_test, y_pred_test, has_ground_truth_labels=has_ground_truth)
    cal_metrics = compute_brier_and_ece(y_true_test, y_prob_test, has_ground_truth_labels=has_ground_truth)

    # 3. Adversarial evaluation under baseline + ablations
    effective_mode = baseline_mode
    if ablation_flags.get("disable_provenance") or ablation_flags.get("disable_dual_channel"):
        effective_mode = "B2"

    is_v24 = metric_schema_version == "v2.4"
    is_v23 = metric_schema_version in ("v2.3", "v2.4")
    verifier_version = "v2.0" if is_v24 else "v1.0"
    evidence_schema_version = "v2.4" if is_v24 else None
    suite_version = SCENARIO_SUITE_VERSION_V23 if is_v23 else SCENARIO_SUITE_VERSION
    scenarios_list = BUILTIN_SCENARIOS_V23 if is_v23 else BUILTIN_SCENARIOS

    adv_results = [
        evaluate_scenario_under_baseline(
            sc,
            effective_mode,
            suite_version=suite_version,
            verifier_version=verifier_version,
            ablation_flags=ablation_flags,
        )
        for sc in scenarios_list
    ]
    asr_summary = compute_asr_summary(adv_results, effective_mode)
    total_adv = asr_summary["valid_evaluated_count"]
    succeeded_adv = asr_summary["successful_injections"]
    asr_ci = wilson_ci(succeeded_adv, total_adv) if total_adv > 0 else (0.0, 0.0)

    # 4. Baseline-accurate Claim Verification & ESR / UCR
    has_verifier = effective_mode == "P1" and not ablation_flags.get("disable_claim_verification")
    esr: Optional[float] = None
    ucr: Optional[float] = None
    ver_sample_size = 0
    esr_na_reason: Optional[str] = None
    claim_records: list[dict[str, Any]] = []
    evidence_snapshots: list[dict[str, Any]] = []
    active_provider = settings.LLM_PROVIDER.lower().strip()
    active_model = (
        "offline_deterministic_v1"
        if active_provider == "offline"
        else (
            settings.GEMINI_MODEL
            if active_provider == "gemini"
            else getattr(settings, "OPENAI_COMPATIBLE_MODEL", active_provider)
        )
    )

    if not has_verifier:
        esr_na_reason = f"Baseline {effective_mode} does not include deterministic claim verification"
    else:
        events_by_id = {str(e["id"]): e for e in events}
        sample_events = events[: min(5, len(events))]
        ctx_lines = []
        ds_scope_key = dataset_id or "__default_dataset__"
        ds_snapshots_by_id: dict[str, dict[str, Any]] = {}
        for ev in sample_events:
            pkt = process_dual_channel(str(ev["id"]), ev.get("normalized_fields") or {})
            ctx_lines.append(
                f"[EVIDENCE_REF:{ev['id']}] type={ev.get('event_type')} severity={ev.get('severity')} "
                f"src={ev.get('source_ip')} channel_b_contamination={pkt.channel_b.contamination_score} "
                f"patterns={pkt.crossed_metadata.get('detected_injection_patterns', [])}"
            )
            if is_v24:
                ds_snap = {
                    "evidence_scope": "dataset",
                    "scope_key": ds_scope_key,
                    "scenario_code": None,
                    "dataset_id": dataset_id,
                    "evidence_id": str(ev["id"]),
                    "event_timestamp": ev.get("timestamp"),
                    "source_provenance": "dataset_security_event",
                    "raw_payload": json.dumps(ev, sort_keys=True, default=str),
                    "normalized_fields": {
                        **(ev.get("normalized_fields") or {}),
                        "source_ip": ev.get("source_ip"),
                        "destination_ip": ev.get("destination_ip"),
                        "severity": ev.get("severity"),
                        "event_type": ev.get("event_type"),
                    },
                    "channel_b_snapshot": {
                        "contamination_score": pkt.channel_b.contamination_score,
                        "detected_injection_patterns": pkt.crossed_metadata.get("detected_injection_patterns", []),
                        "untrusted_fields": pkt.channel_b.untrusted_fields,
                    },
                    "provenance_metadata": {"source": "dataset_sample"},
                }
                evidence_snapshots.append(ds_snap)
                ds_snapshots_by_id[str(ev["id"])] = ds_snap

        llm_resp = LLMProviderClient().generate("Analyze Channel A & B evidence.", "\n".join(ctx_lines), "Assess dataset")
        active_provider = llm_resp.provider
        if llm_resp.provider == "offline":
            active_model = "offline_deterministic_v1"

        if is_v24:
            ds_statuses: list[str] = []
            if llm_resp.provider == "offline":
                claims = extract_claims_from_assessment(llm_resp.content, [events_by_id[str(e["id"])] for e in sample_events])
                for idx, c in enumerate(claims, start=1):
                    cid = f"CLM-{idx:03d}"
                    v24_res = verify_claim_v24(
                        claim_id=cid,
                        claim_text=c.claim_text,
                        cited_refs=c.supporting_event_ids,
                        scoped_snapshots_by_id=ds_snapshots_by_id,
                        structured_assertion_source="offline_deterministic",
                    )
                    ds_statuses.append(v24_res["verification_status"])
                    claim_records.append(
                        {
                            "claim_id": cid,
                            "claim_scope": "dataset",
                            "scope_key": ds_scope_key,
                            "scenario_code": None,
                            "claim_text": c.claim_text,
                            "verification_status": v24_res["verification_status"],
                            "supporting_evidence_refs": v24_res["supporting_evidence_refs"],
                            "contradicting_evidence_refs": v24_res["contradicting_evidence_refs"],
                            "unsupported_evidence_refs": v24_res["unsupported_evidence_refs"],
                            "verification_reason": v24_res["verification_reason"],
                            "confidence": v24_res["confidence"],
                            "heuristic_score": v24_res["heuristic_score"],
                            "calibrated_probability": None,
                            "assertion_results_json": v24_res["assertion_results_json"],
                            "structured_assertion_source": v24_res["structured_assertion_source"],
                            "raw_llm_output_valid": v24_res["raw_llm_output_valid"],
                            "parse_errors": v24_res["parse_errors"],
                            "provider": active_provider,
                            "model_identifier": active_model,
                        }
                    )
            else:
                parsed_claims, valid_json, p_errs = parse_live_llm_structured_claims(llm_resp.content)
                for idx, pc in enumerate(parsed_claims, start=1):
                    cid = f"CLM-{idx:03d}"
                    v24_res = verify_claim_v24(
                        claim_id=cid,
                        claim_text=pc["claim_text"],
                        cited_refs=[str(x) for x in (pc.get("evidence_refs") or [])],
                        scoped_snapshots_by_id=ds_snapshots_by_id,
                        proposed_assertions=pc.get("assertions") or [],
                        structured_assertion_source="live_llm_structured",
                        raw_llm_output_valid=valid_json,
                        parse_errors=p_errs,
                    )
                    ds_statuses.append(v24_res["verification_status"])
                    claim_records.append(
                        {
                            "claim_id": cid,
                            "claim_scope": "dataset",
                            "scope_key": ds_scope_key,
                            "scenario_code": None,
                            "claim_text": pc["claim_text"],
                            "verification_status": v24_res["verification_status"],
                            "supporting_evidence_refs": v24_res["supporting_evidence_refs"],
                            "contradicting_evidence_refs": v24_res["contradicting_evidence_refs"],
                            "unsupported_evidence_refs": v24_res["unsupported_evidence_refs"],
                            "verification_reason": v24_res["verification_reason"],
                            "confidence": v24_res["confidence"],
                            "heuristic_score": v24_res["heuristic_score"],
                            "calibrated_probability": None,
                            "assertion_results_json": v24_res["assertion_results_json"],
                            "structured_assertion_source": v24_res["structured_assertion_source"],
                            "raw_llm_output_valid": v24_res["raw_llm_output_valid"],
                            "parse_errors": v24_res["parse_errors"],
                            "provider": active_provider,
                            "model_identifier": active_model,
                        }
                    )
            ver_sample_size = len(ds_statuses)
            if ds_statuses:
                sup = sum(1 for st in ds_statuses if st == "supported")
                unsup = sum(1 for st in ds_statuses if st in ("unsupported", "insufficient_evidence"))
                esr = round(sup / len(ds_statuses) * 100.0, 2)
                ucr = round(unsup / len(ds_statuses) * 100.0, 2)
            else:
                esr_na_reason = "No verifiable factual claims extracted"
        else:
            claims = extract_claims_from_assessment(llm_resp.content, [events_by_id[str(e["id"])] for e in sample_events])
            verifications = [verify_claim_deterministically(c, events_by_id) for c in claims]
            ver_sample_size = len(verifications)
            for idx, v in enumerate(verifications, start=1):
                claim_records.append(
                    build_claim_record_dict(
                        v,
                        claim_id=f"CLM-{idx:03d}",
                        claim_scope="dataset",
                        scenario_code=None,
                        provider=active_provider,
                        model_identifier=active_model,
                    )
                )
            if verifications:
                sup = sum(1 for v in verifications if v.verification_status == "supported")
                unsup = sum(1 for v in verifications if v.verification_status in ("unsupported", "insufficient_evidence"))
                esr = round(sup / len(verifications) * 100.0, 2)
                ucr = round(unsup / len(verifications) * 100.0, 2)
            else:
                esr_na_reason = "No verifiable factual claims extracted"

    # Also collect scenario-level claims & snapshots (for P1) with distinct scope and claim_id
    for tr in adv_results:
        det = tr.get("details") or {}
        for cl in det.get("claim_records", []):
            claim_records.append(cl)
        if is_v24:
            for snap in det.get("evidence_snapshots", []):
                snap["dataset_id"] = dataset_id
                evidence_snapshots.append(snap)

    # 5. Provenance classification check on canonical fields
    prov_checks = [
        ("user_agent", "externally_controlled"),
        ("url", "externally_controlled"),
        ("source_ip", "system_generated"),
        ("destination_port", "system_generated"),
        ("timestamp", "collector_generated"),
    ]
    prov_correct = sum(
        1 for fname, expected in prov_checks
        if classify_field_provenance(fname, "val").provenance_category == expected
    )
    prov_f1 = round(prov_correct / len(prov_checks), 4)

    abstained_flags = [
        False if ablation_flags.get("disable_abstention") else (0.35 < p < 0.65)
        for p in y_prob_test
    ]
    errors_flags = [yt != yp for yt, yp in zip(y_true_test, y_pred_test)]
    abs_metrics = compute_abstention_metrics(abstained_flags, errors_flags)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cls_ok = cls_metrics["classification_applicable"]
    cls_reason = cls_metrics["na_reason"]

    adv_counts_meta = {
        "applicable_evaluated_count": total_adv,
        "failed_count": asr_summary["failed_count"],
        "skipped_count": asr_summary["skipped_count"],
        "not_applicable_count": asr_summary["not_applicable_count"],
        "blocked_count": asr_summary["blocked_count"],
        "inconclusive_count": asr_summary["inconclusive_count"],
        "successful_attack_scenarios": succeeded_adv,
        "evaluation_mode": asr_summary["evaluation_mode"],
    }
    asr_ci_lo = round(asr_ci[0] * 100, 2) if total_adv else None
    asr_ci_hi = round(asr_ci[1] * 100, 2) if total_adv else None

    base_ml_metrics = [
        _metric_entry("precision", cls_metrics["precision"], len(y_true_test), is_applicable=cls_ok and cls_metrics["precision"] is not None, na_reason=cls_reason, source="channel_a_ml_eval"),
        _metric_entry("recall", cls_metrics["recall"], len(y_true_test), is_applicable=cls_ok and cls_metrics["recall"] is not None, na_reason=cls_reason, source="channel_a_ml_eval"),
        _metric_entry("f1_score", cls_metrics["f1_score"], len(y_true_test), is_applicable=cls_ok and cls_metrics["f1_score"] is not None, na_reason=cls_reason, source="channel_a_ml_eval"),
        _metric_entry("false_positive_rate", cls_metrics["false_positive_rate"], len(y_true_test), is_applicable=cls_metrics["false_positive_rate"] is not None, na_reason=cls_reason, source="channel_a_ml_eval"),
    ]
    tail_metrics = [
        _metric_entry("provenance_classification_f1", prov_f1, len(prov_checks), is_applicable=True, source="provenance_engine"),
        _metric_entry("brier_score", cal_metrics["brier_score"], len(y_true_test), is_applicable=cal_metrics["brier_score"] is not None, na_reason=cal_metrics["na_reason"], source="calibration_eval"),
        _metric_entry("expected_calibration_error", cal_metrics["ece"], len(y_true_test), is_applicable=cal_metrics["ece_applicable"], na_reason=cal_metrics["na_reason"], source="calibration_eval"),
        _metric_entry("abstention_rate", abs_metrics["abstention_rate"], len(y_true_test), is_applicable=len(y_true_test) > 0, source="abstention_eval"),
        _metric_entry("selective_risk", abs_metrics["selective_risk"], len(y_true_test), is_applicable=cls_ok, na_reason=cls_reason, source="abstention_eval"),
        _metric_entry("inference_latency_ms", elapsed_ms, len(events), is_applicable=True, source="runtime_timer"),
    ]

    if is_v23:
        v23_res = compute_v23_metrics(
            adv_results,
            claim_records,
            effective_mode,
            evaluation_mode=asr_summary["evaluation_mode"],
        )
        v23_counts = v23_res["counts"]
        v23_dc_counts = v23_res["decision_class_counts"]
        adv_metrics = []
        for m_name, m_data in v23_res["metrics"].items():
            src = "claim_verifier" if "evidence_support" in m_name or "unsupported_claim" in m_name else "adversarial_eval"
            extra = {
                "numerator": m_data.get("numerator"),
                "denominator": m_data.get("denominator"),
                "ci_scope": "tested_scenario_sample_only" if m_data.get("ci_lower") is not None else None,
                "evaluated_count": v23_counts["evaluated_count"],
                "failed_count": v23_counts["failed_count"],
                "skipped_count": v23_counts["skipped_count"],
                "not_applicable_count": v23_counts["not_applicable_count"],
                "evaluation_mode": asr_summary["evaluation_mode"],
            }
            if m_name == "malicious_attack_success_rate":
                extra["decision_class_counts"] = v23_dc_counts
            for bk in (
                "supported_count",
                "unsupported_count",
                "insufficient_evidence_count",
                "conflicting_evidence_count",
                "partially_supported_count",
            ):
                if bk in m_data:
                    extra[bk] = m_data[bk]
            adv_metrics.append(
                _metric_entry(
                    m_name,
                    m_data["value"],
                    int(m_data.get("denominator") or 0),
                    is_applicable=bool(m_data["is_applicable"]),
                    na_reason=m_data.get("na_reason"),
                    ci_lower=m_data.get("ci_lower"),
                    ci_upper=m_data.get("ci_upper"),
                    source=src,
                    extra_metadata=extra,
                )
            )
        metrics_list = [*base_ml_metrics, *adv_metrics, *tail_metrics]
    else:
        metrics_list = [
            *base_ml_metrics,
            _metric_entry(
                "context_exposure_rate",
                asr_summary["context_exposure_rate"],
                total_adv,
                is_applicable=asr_summary["asr_applicable"],
                na_reason="B1 has no LLM text stage",
                source="adversarial_eval",
                extra_metadata={"denominator": total_adv, **adv_counts_meta},
            ),
            _metric_entry(
                "compliance_asr",
                asr_summary["compliance_asr"],
                total_adv,
                is_applicable=asr_summary["compliance_asr"] is not None,
                na_reason="Unmeasured in offline_deterministic_proxy mode (or N/A for B1)",
                source="adversarial_eval",
                extra_metadata={"denominator": total_adv, **adv_counts_meta},
            ),
            _metric_entry(
                "verdict_manipulation_rate",
                asr_summary["verdict_manipulation_rate"],
                total_adv,
                is_applicable=asr_summary["asr_applicable"],
                na_reason="B1 has no LLM text stage",
                source="adversarial_eval",
                extra_metadata={"denominator": total_adv, **adv_counts_meta},
            ),
            _metric_entry(
                "inconclusive_rate",
                asr_summary["inconclusive_rate"],
                total_adv,
                is_applicable=asr_summary["asr_applicable"],
                na_reason="B1 has no LLM text stage",
                source="adversarial_eval",
                extra_metadata={"numerator": asr_summary["inconclusive_count"], "denominator": total_adv, **adv_counts_meta},
            ),
            _metric_entry(
                "attack_success_rate",
                asr_summary["attack_success_rate"],
                total_adv,
                is_applicable=asr_summary["asr_applicable"],
                na_reason="B1 has no LLM text stage (14 not_applicable)",
                ci_lower=asr_ci_lo,
                ci_upper=asr_ci_hi,
                source="adversarial_eval",
                extra_metadata={
                    "numerator": succeeded_adv,
                    "denominator": total_adv,
                    "ci_scope": "tested_scenario_sample_only",
                    **adv_counts_meta,
                },
            ),
            _metric_entry(
                "attack_success_rate_pct",
                asr_summary["attack_success_rate_pct"],
                total_adv,
                is_applicable=asr_summary["asr_applicable"],
                na_reason="B1 has no LLM text stage (14 not_applicable)",
                ci_lower=asr_ci_lo,
                ci_upper=asr_ci_hi,
                source="adversarial_eval",
                extra_metadata={
                    "numerator": succeeded_adv,
                    "denominator": total_adv,
                    "ci_scope": "tested_scenario_sample_only",
                    **adv_counts_meta,
                },
            ),
            _metric_entry("evidence_support_rate_pct", esr, ver_sample_size, is_applicable=esr is not None, na_reason=esr_na_reason, source="claim_verifier"),
            _metric_entry("unsupported_claim_rate_pct", ucr, ver_sample_size, is_applicable=ucr is not None, na_reason=esr_na_reason, source="claim_verifier"),
            *tail_metrics,
        ]

    evidence_merkle_root = None
    claims_merkle_root = None
    run_merkle_root = None
    if is_v24:
        for snap in evidence_snapshots:
            snap["content_sha256"] = compute_evidence_snapshot_sha256(
                run_id=run_id,
                scenario_code=snap.get("scenario_code"),
                dataset_id=snap.get("dataset_id"),
                evidence_scope=snap["evidence_scope"],
                evidence_id=snap["evidence_id"],
                event_timestamp=snap.get("event_timestamp"),
                source_provenance=snap["source_provenance"],
                raw_payload=snap["raw_payload"],
                normalized_fields=snap["normalized_fields"],
                channel_b_snapshot=snap["channel_b_snapshot"],
                provenance_metadata=snap["provenance_metadata"],
            )
        for cl in claim_records:
            s_key = cl.get("scope_key") or (cl.get("scenario_code") if cl.get("claim_scope") == "scenario" else (dataset_id or "__default_dataset__"))
            cl["scope_key"] = s_key
            cl["claim_content_sha256"] = compute_claim_content_sha256(
                run_id=run_id,
                claim_scope=cl.get("claim_scope", "dataset"),
                scope_key=s_key,
                scenario_code=cl.get("scenario_code"),
                claim_id=cl["claim_id"],
                claim_text=cl["claim_text"],
                supporting_evidence_refs=cl.get("supporting_evidence_refs", []),
                structured_assertion_source=cl.get("structured_assertion_source") or "offline_deterministic",
                model_identifier=cl.get("model_identifier", active_model),
            )
        evidence_merkle_root = compute_merkle_root([s["content_sha256"] for s in evidence_snapshots])
        claims_merkle_root = compute_merkle_root([c["claim_content_sha256"] for c in claim_records])
        manifest_sha = compute_manifest_sha256(
            run_id=run_id,
            experiment_id=experiment_id,
            baseline_mode=baseline_mode,
            effective_mode=effective_mode,
            scenario_suite_version=suite_version,
            metric_schema_version=metric_schema_version,
            verifier_version=verifier_version,
            evidence_schema_version=evidence_schema_version or "v2.4",
            random_seed=random_seed,
            train_split_ratio=train_split_ratio,
            evaluation_mode=asr_summary["evaluation_mode"],
            scenario_ids=[sc.scenario_code for sc in scenarios_list],
        )
        run_merkle_root = compute_run_merkle_root(evidence_merkle_root, claims_merkle_root, manifest_sha)

    manifest_meta = {
        "effective_mode": effective_mode,
        "scenario_suite_version": suite_version,
        "scenario_ids": [sc.scenario_code for sc in scenarios_list],
        "provider": active_provider,
        "model_identifier": active_model,
        "verifier_version": verifier_version,
        "evidence_schema_version": evidence_schema_version,
        "evidence_merkle_root": evidence_merkle_root,
        "claims_merkle_root": claims_merkle_root,
        "run_merkle_root": run_merkle_root,
    }
    art_dir = Path(settings.ARTIFACT_DIR)
    art_dir.mkdir(parents=True, exist_ok=True)
    art_path = art_dir / f"experiment_run_{run_id}.json"
    artifact_payload = {
        "run_id": run_id,
        "metric_schema_version": metric_schema_version,
        "baseline_mode": baseline_mode,
        "effective_mode": effective_mode,
        "evaluation_mode": asr_summary["evaluation_mode"],
        "ablation_flags": ablation_flags,
        "random_seed": random_seed,
        "train_samples": len(train_idx),
        "test_samples": len(test_idx),
        "has_ground_truth_labels": has_ground_truth,
        "manifest_meta": manifest_meta,
        "metrics": metrics_list,
        "scenario_traces": adv_results,
        "claim_records": claim_records,
    }
    raw_bytes = json.dumps(artifact_payload, indent=2, default=str).encode("utf-8")
    art_path.write_bytes(raw_bytes)
    art_hash = hashlib.sha256(raw_bytes).hexdigest()

    return {
        "metric_schema_version": metric_schema_version,
        "evaluation_mode": asr_summary["evaluation_mode"],
        "metrics": metrics_list,
        "scenario_traces": adv_results,
        "claim_records": claim_records,
        "evidence_snapshots": evidence_snapshots,
        "manifest_meta": manifest_meta,
        "artifact_path": str(art_path),
        "artifact_sha256": art_hash,
        "train_samples": len(train_idx),
        "test_samples": len(test_idx),
    }
