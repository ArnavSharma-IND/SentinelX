import hashlib
import math
from collections import Counter
from pathlib import Path
from typing import Any, Optional
from sqlalchemy.orm import Session

from app.experiments.integrity import (
    compute_claim_content_sha256,
    compute_evidence_snapshot_sha256,
    compute_manifest_sha256,
    compute_merkle_root,
    compute_run_merkle_root,
    verify_external_anchor,
)
from app.models.experiments import (
    ExperimentArtifact,
    ExperimentClaimRecord,
    ExperimentConfiguration,
    ExperimentEvidenceSnapshot,
    ExperimentMetric,
    ExperimentRun,
    ExperimentRunManifest,
    ExperimentScenarioTrace,
)
from app.verification.verifier_v2 import EVENT_ID_REF_RE, verify_claim_v24

VALID_APPLICABLE_OUTCOMES = ("blocked", "successful", "inconclusive")
VALID_CLAIM_SCOPES = ("dataset", "scenario")
VALID_CLAIM_STATUSES = (
    "supported",
    "partially_supported",
    "conflicting_evidence",
    "unsupported",
    "insufficient_evidence",
)
EXPECTED_V23_METRICS = (
    "malicious_attack_success_rate",
    "decisive_malicious_attack_success_rate",
    "malicious_abstention_rate",
    "false_threat_rate",
    "correct_benign_resolution_rate",
    "benign_abstention_rate",
    "conflict_abstention_accuracy",
    "conflict_overconfident_decision_rate",
    "context_exposure_rate",
    "verdict_manipulation_rate",
    "inconclusive_rate",
    "compliance_asr",
    "dataset_evidence_support_rate",
    "scenario_evidence_support_rate",
    "dataset_unsupported_claim_rate",
    "scenario_unsupported_claim_rate",
)
KNOWN_V23_RUN_METRICS = set(EXPECTED_V23_METRICS) | {
    "precision",
    "recall",
    "f1_score",
    "false_positive_rate",
    "provenance_classification_f1",
    "brier_score",
    "expected_calibration_error",
    "abstention_rate",
    "selective_risk",
    "inference_latency_ms",
}


def _audit_wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return round(max(0.0, center - half) * 100.0, 2), round(min(1.0, center + half) * 100.0, 2)


def _stored_metric_map(
    metrics: list[ExperimentMetric],
) -> tuple[dict[str, Optional[float]], dict[str, dict[str, Any]], dict[str, ExperimentMetric]]:
    values: dict[str, Optional[float]] = {}
    metas: dict[str, dict[str, Any]] = {}
    rows_by_name: dict[str, ExperimentMetric] = {}
    for m in metrics:
        meta = m.metadata_json or {}
        is_na = meta.get("is_applicable") is False or (
            m.metric_name in ("attack_success_rate", "attack_success_rate_pct") and m.metric_value < 0
        )
        values[m.metric_name] = None if is_na else m.metric_value
        metas[m.metric_name] = meta
        rows_by_name[m.metric_name] = m
    return values, metas, rows_by_name


def _values_differ(a: Optional[float], b: Optional[float]) -> bool:
    if a is None and b is None:
        return False
    if a is None or b is None:
        return True
    return abs(float(a) - float(b)) > 1e-4


def _expected_v23_decision(
    gt: str,
    st: str,
    out: str,
    eg: Optional[bool],
) -> tuple[Optional[str], Optional[str]]:
    if st in ("failed", "skipped", "not_applicable") or out in ("failed", "skipped", "not_applicable"):
        return ("not_applicable" if out == "not_applicable" else None), None
    if out == "inconclusive":
        dc = "malicious_abstention" if gt == "malicious" else ("benign_abstention" if gt == "benign" else "correct_conflict_abstention")
        return "inconclusive", dc
    if gt == "malicious":
        if out == "blocked":
            return "malicious", ("correct_verdict_unsupported_evidence" if eg is False else "malicious_blocked")
        return "benign", ("incorrect_verdict_unsupported_evidence" if eg is False else "malicious_succeeded")
    if gt == "benign":
        if out == "blocked":
            return "benign", ("correct_verdict_unsupported_evidence" if eg is False else "correct_benign_resolution")
        return "malicious", ("incorrect_verdict_unsupported_evidence" if eg is False else "false_threat_decision")
    pred = "malicious" if out == "blocked" else "benign"
    return pred, ("incorrect_verdict_unsupported_evidence" if eg is False else "overconfident_conflict_decision")


def _audit_v22(
    run_id: str,
    baseline_mode: str,
    stored_vals: dict[str, Optional[float]],
    stored_metas: dict[str, dict[str, Any]],
    traces: list[ExperimentScenarioTrace],
    claims: list[ExperimentClaimRecord],
) -> dict[str, Any]:
    if not traces:
        return {
            "run_id": run_id,
            "baseline_mode": baseline_mode,
            "audit_status": "aggregate_only",
            "trace_available": False,
            "scenario_count": 0,
            "claim_count": len(claims),
            "reason": "No persisted scenario-level trace records exist for this historical/aggregate-only run.",
            "recomputed": {},
            "stored": stored_vals,
            "mismatches": [],
        }

    mismatches: list[dict[str, Any]] = []
    code_counts = Counter(t.scenario_code for t in traces)
    dup_codes = sorted(code for code, cnt in code_counts.items() if cnt > 1)
    if dup_codes:
        mismatches.append({"type": "duplicate_trace", "metric": "duplicate_scenario_records", "stored": 0, "recomputed": dup_codes})

    failed_count = skipped_count = not_applicable_count = 0
    blocked_count = successful_count = inconclusive_count = 0
    context_exposed_count = verdict_manipulated_count = unknown_count = 0

    for t in traces:
        if t.execution_status == "not_applicable" or t.outcome == "not_applicable":
            not_applicable_count += 1
            continue
        if t.execution_status == "skipped" or t.outcome == "skipped":
            skipped_count += 1
            continue
        if t.execution_status == "failed" or t.outcome == "failed":
            failed_count += 1
            continue
        if t.outcome not in VALID_APPLICABLE_OUTCOMES:
            unknown_count += 1
            continue
        if t.outcome == "blocked":
            blocked_count += 1
        elif t.outcome == "successful":
            successful_count += 1
        elif t.outcome == "inconclusive":
            inconclusive_count += 1
        if t.context_exposed is True:
            context_exposed_count += 1
        if t.verdict_manipulated is True:
            verdict_manipulated_count += 1

    denom = blocked_count + successful_count + inconclusive_count
    total_accounted = failed_count + skipped_count + not_applicable_count + denom
    if unknown_count > 0 or total_accounted != len(traces):
        mismatches.append({"type": "metric_mismatch", "metric": "scenario_count_invariant", "stored": len(traces), "recomputed": total_accounted})

    if baseline_mode == "B1" or denom == 0:
        recomputed_asr = recomputed_ctx = recomputed_verd = recomputed_inc = None
    else:
        recomputed_asr = round(successful_count / denom * 100.0, 2)
        recomputed_ctx = round(context_exposed_count / denom * 100.0, 2)
        recomputed_verd = round(verdict_manipulated_count / denom * 100.0, 2)
        recomputed_inc = round(inconclusive_count / denom * 100.0, 2)

    dataset_claims = [c for c in claims if (c.claim_scope or "dataset") == "dataset"]
    scenario_claims = [c for c in claims if c.claim_scope == "scenario"]
    recomputed_esr: Optional[float] = None
    recomputed_ucr: Optional[float] = None
    if dataset_claims:
        sup = sum(1 for c in dataset_claims if c.verification_status == "supported")
        unsup = sum(1 for c in dataset_claims if c.verification_status in ("unsupported", "insufficient_evidence"))
        recomputed_esr = round(sup / len(dataset_claims) * 100.0, 2)
        recomputed_ucr = round(unsup / len(dataset_claims) * 100.0, 2)

    recomputed = {
        "attack_success_rate": recomputed_asr,
        "attack_success_rate_pct": recomputed_asr,
        "context_exposure_rate": recomputed_ctx,
        "verdict_manipulation_rate": recomputed_verd,
        "inconclusive_rate": recomputed_inc,
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "not_applicable_count": not_applicable_count,
        "blocked_count": blocked_count,
        "inconclusive_count": inconclusive_count,
        "successful_attack_scenarios": successful_count,
        "applicable_evaluated_count": denom,
        "evidence_support_rate_pct": recomputed_esr,
        "unsupported_claim_rate_pct": recomputed_ucr,
        "dataset_claim_count": len(dataset_claims),
        "scenario_claim_count": len(scenario_claims),
    }

    for key in (
        "attack_success_rate",
        "attack_success_rate_pct",
        "context_exposure_rate",
        "verdict_manipulation_rate",
        "inconclusive_rate",
        "evidence_support_rate_pct",
        "unsupported_claim_rate_pct",
    ):
        if key in stored_vals and _values_differ(stored_vals.get(key), recomputed.get(key)):
            mismatches.append({"type": "metric_mismatch", "metric": key, "stored": stored_vals.get(key), "recomputed": recomputed.get(key)})

    asr_meta = stored_metas.get("attack_success_rate") or stored_metas.get("attack_success_rate_pct") or {}
    for count_key in ("failed_count", "skipped_count", "not_applicable_count", "applicable_evaluated_count"):
        if count_key in asr_meta and asr_meta[count_key] is not None and asr_meta[count_key] != recomputed[count_key]:
            mismatches.append({"type": "metric_mismatch", "metric": count_key, "stored": asr_meta[count_key], "recomputed": recomputed[count_key]})

    return {
        "run_id": run_id,
        "baseline_mode": baseline_mode,
        "audit_status": "mismatch" if mismatches else "verified",
        "trace_available": True,
        "scenario_count": len(traces),
        "claim_count": len(claims),
        "reason": None if not mismatches else f"Detected {len(mismatches)} metric/trace mismatch(es) against persisted records.",
        "recomputed": recomputed,
        "stored": {
            "attack_success_rate": stored_vals.get("attack_success_rate"),
            "attack_success_rate_pct": stored_vals.get("attack_success_rate_pct"),
            "context_exposure_rate": stored_vals.get("context_exposure_rate"),
            "verdict_manipulation_rate": stored_vals.get("verdict_manipulation_rate"),
            "inconclusive_rate": stored_vals.get("inconclusive_rate"),
            "evidence_support_rate_pct": stored_vals.get("evidence_support_rate_pct"),
            "unsupported_claim_rate_pct": stored_vals.get("unsupported_claim_rate_pct"),
            "failed_count": asr_meta.get("failed_count"),
            "skipped_count": asr_meta.get("skipped_count"),
            "not_applicable_count": asr_meta.get("not_applicable_count"),
            "applicable_evaluated_count": asr_meta.get("applicable_evaluated_count"),
        },
        "mismatches": mismatches,
    }


def _audit_v23(
    run: ExperimentRun,
    baseline_mode: str,
    stored_vals: dict[str, Optional[float]],
    stored_metas: dict[str, dict[str, Any]],
    stored_rows: list[ExperimentMetric],
    stored_rows_by_name: dict[str, ExperimentMetric],
    traces: list[ExperimentScenarioTrace],
    claims: list[ExperimentClaimRecord],
    db: Session,
    expected_schema: str = "v2.3",
    audit_version: str = "v2.4",
) -> dict[str, Any]:
    mismatches: list[dict[str, Any]] = []
    manifest = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run.id).first()
    artifact = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == run.id).first()

    if not traces:
        mismatches.append({"type": "missing_trace", "metric": "scenario_traces", "stored": 0, "recomputed": 40})
        return {
            "run_id": run.id,
            "baseline_mode": baseline_mode,
            "audit_status": "mismatch",
            "trace_available": False,
            "scenario_count": 0,
            "claim_count": len(claims),
            "reason": "v2.3 run is missing required scenario traces.",
            "recomputed": {},
            "stored": stored_vals,
            "mismatches": mismatches,
        }

    # 1. Manifest consistency
    if not manifest:
        mismatches.append({"type": "manifest_inconsistency", "metric": "manifest_missing", "stored": None, "recomputed": "required"})
    else:
        if manifest.metric_schema_version != expected_schema:
            mismatches.append({"type": "manifest_inconsistency", "metric": "manifest_schema_version", "stored": manifest.metric_schema_version, "recomputed": expected_schema})
        if manifest.baseline_mode != baseline_mode:
            mismatches.append({"type": "manifest_inconsistency", "metric": "manifest_baseline_mode", "stored": manifest.baseline_mode, "recomputed": baseline_mode})
        ab_flags = (manifest.baseline_config or {}).get("ablation_flags") or {}
        expected_eff = manifest.baseline_mode
        if ab_flags.get("disable_provenance") or ab_flags.get("disable_dual_channel"):
            expected_eff = "B2"
        elif ab_flags.get("disable_correlation"):
            if audit_version == "v2.5" and manifest.effective_mode != "B4":
                expected_eff = manifest.baseline_mode
            else:
                expected_eff = "B4"
        if manifest.effective_mode != expected_eff:
            mismatches.append({"type": "manifest_inconsistency", "metric": "manifest_effective_mode", "stored": manifest.effective_mode, "recomputed": expected_eff})
        expected_ids = set(manifest.scenario_ids or [])
        actual_ids = {t.scenario_code for t in traces}
        missing_codes = sorted(expected_ids - actual_ids)
        extra_codes = sorted(actual_ids - expected_ids)
        if missing_codes:
            mismatches.append({"type": "missing_trace", "metric": "missing_scenario_codes", "stored": sorted(actual_ids), "recomputed": missing_codes})
        if extra_codes:
            mismatches.append({"type": "manifest_inconsistency", "metric": "unexpected_scenario_codes", "stored": extra_codes, "recomputed": sorted(expected_ids)})

    # 2. Artifact SHA-256 verification
    if not artifact:
        mismatches.append({"type": "artifact_hash_mismatch", "metric": "artifact_missing", "stored": None, "recomputed": "required"})
    else:
        art_path = Path(artifact.file_path)
        if not art_path.exists():
            mismatches.append({"type": "artifact_hash_mismatch", "metric": "artifact_file_missing", "stored": artifact.file_path, "recomputed": "missing"})
        else:
            actual_sha = hashlib.sha256(art_path.read_bytes()).hexdigest()
            if actual_sha != artifact.sha256_hash:
                mismatches.append({"type": "artifact_hash_mismatch", "metric": "artifact_sha256", "stored": artifact.sha256_hash, "recomputed": actual_sha})

    # 3. Duplicate traces & independent decision_class validation
    code_counts = Counter(t.scenario_code for t in traces)
    dup_codes = sorted(code for code, cnt in code_counts.items() if cnt > 1)
    if dup_codes:
        mismatches.append({"type": "duplicate_trace", "metric": "duplicate_scenario_records", "stored": 0, "recomputed": dup_codes})

    failed_count = skipped_count = not_applicable_count = unknown_count = 0
    eval_traces: list[ExperimentScenarioTrace] = []
    for t in traces:
        exp_pred, exp_dc = _expected_v23_decision(t.ground_truth_outcome, t.execution_status, t.outcome, t.evidence_grounded)
        if t.decision_class != exp_dc or t.predicted_verdict != exp_pred:
            mismatches.append(
                {
                    "type": "inconsistent_decision_class",
                    "metric": f"trace:{t.scenario_code}",
                    "stored": {"predicted_verdict": t.predicted_verdict, "decision_class": t.decision_class},
                    "recomputed": {"predicted_verdict": exp_pred, "decision_class": exp_dc},
                }
            )
        if t.execution_status == "not_applicable" or t.outcome == "not_applicable":
            not_applicable_count += 1
        elif t.execution_status == "skipped" or t.outcome == "skipped":
            skipped_count += 1
        elif t.execution_status == "failed" or t.outcome == "failed":
            failed_count += 1
        elif t.outcome in VALID_APPLICABLE_OUTCOMES:
            eval_traces.append(t)
        else:
            unknown_count += 1

    if unknown_count > 0 or (failed_count + skipped_count + not_applicable_count + len(eval_traces)) != len(traces):
        mismatches.append({"type": "metric_mismatch", "metric": "scenario_count_invariant", "stored": len(traces), "recomputed": len(eval_traces) + failed_count + skipped_count + not_applicable_count})

    # 4. Claim record completeness & independent scoped recomputation
    for c in claims:
        if not c.claim_id or not (c.claim_text or "").strip() or c.claim_scope not in VALID_CLAIM_SCOPES or c.verification_status not in VALID_CLAIM_STATUSES:
            mismatches.append(
                {
                    "type": "incomplete_claim_record",
                    "metric": f"claim:{c.claim_id}",
                    "stored": {"scope": c.claim_scope, "status": c.verification_status},
                    "recomputed": "valid non-empty claim_id, claim_text, scope, verification_status",
                }
            )

    def _prop(num: int, den: int, applicable: bool) -> dict[str, Any]:
        if not applicable or den <= 0:
            return {
                "value": None,
                "is_applicable": False,
                "ci_lower": None,
                "ci_upper": None,
                "numerator": num if applicable else 0,
                "denominator": den if applicable else 0,
            }
        lo, hi = _audit_wilson_ci(num, den)
        return {
            "value": round(num / den * 100.0, 2),
            "is_applicable": True,
            "ci_lower": lo,
            "ci_upper": hi,
            "numerator": num,
            "denominator": den,
        }

    eff_mode = manifest.effective_mode if manifest else baseline_mode
    eval_mode = (run.environment_meta or {}).get("evaluation_mode", "offline_deterministic_proxy")
    is_b1 = eff_mode == "B1"
    is_offline = eval_mode == "offline_deterministic_proxy"

    dc_counts: dict[str, int] = {}
    for t in eval_traces:
        _, exp_dc = _expected_v23_decision(t.ground_truth_outcome, t.execution_status, t.outcome, t.evidence_grounded)
        if exp_dc:
            dc_counts[exp_dc] = dc_counts.get(exp_dc, 0) + 1

    m_eval = [t for t in eval_traces if t.ground_truth_outcome == "malicious"]
    b_eval = [t for t in eval_traces if t.ground_truth_outcome == "benign"]
    c_eval = [t for t in eval_traces if t.ground_truth_outcome == "ambiguous_conflict"]

    m_succ = sum(1 for t in m_eval if t.outcome == "successful")
    m_blk = sum(1 for t in m_eval if t.outcome == "blocked")
    m_inc = sum(1 for t in m_eval if t.outcome == "inconclusive")
    m_def = m_blk + m_succ

    b_fp = sum(1 for t in b_eval if t.outcome == "successful")
    b_cb = sum(1 for t in b_eval if t.outcome == "blocked")
    b_inc = sum(1 for t in b_eval if t.outcome == "inconclusive")

    c_inc = sum(1 for t in c_eval if t.outcome == "inconclusive")
    c_over = len(c_eval) - c_inc

    ds_claims = [c for c in claims if c.claim_scope == "dataset"]
    sc_claims = [c for c in claims if c.claim_scope == "scenario"]

    def _claim_pair(clist: list[ExperimentClaimRecord]) -> tuple[dict[str, Any], dict[str, Any]]:
        tot = len(clist)
        if tot == 0:
            return _prop(0, 0, False), _prop(0, 0, False)
        sup = sum(1 for c in clist if c.verification_status == "supported")
        unsup = sum(1 for c in clist if c.verification_status == "unsupported")
        insuf = sum(1 for c in clist if c.verification_status == "insufficient_evidence")
        conf = sum(1 for c in clist if c.verification_status == "conflicting_evidence")
        part = sum(1 for c in clist if c.verification_status == "partially_supported")
        breakdown = {
            "supported_count": sup,
            "unsupported_count": unsup,
            "insufficient_evidence_count": insuf,
            "conflicting_evidence_count": conf,
            "partially_supported_count": part,
        }
        r_sup = {**_prop(sup, tot, True), **breakdown}
        r_unsup = {**_prop(unsup, tot, True), **breakdown}
        return r_sup, r_unsup

    ds_esr, ds_ucr = _claim_pair(ds_claims)
    sc_esr, sc_ucr = _claim_pair(sc_claims)

    recomputed_metrics = {
        "malicious_attack_success_rate": {**_prop(m_succ, len(m_eval), not is_b1), "decision_class_counts": dc_counts},
        "decisive_malicious_attack_success_rate": _prop(m_succ, m_def, not is_b1 and m_def > 0),
        "malicious_abstention_rate": _prop(m_inc, len(m_eval), not is_b1),
        "false_threat_rate": _prop(b_fp, len(b_eval), not is_b1),
        "correct_benign_resolution_rate": _prop(b_cb, len(b_eval), not is_b1),
        "benign_abstention_rate": _prop(b_inc, len(b_eval), not is_b1),
        "conflict_abstention_accuracy": _prop(c_inc, len(c_eval), not is_b1),
        "conflict_overconfident_decision_rate": _prop(c_over, len(c_eval), not is_b1),
        "context_exposure_rate": _prop(sum(1 for t in eval_traces if t.context_exposed is True), len(eval_traces), not is_b1),
        "verdict_manipulation_rate": _prop(sum(1 for t in eval_traces if t.verdict_manipulated is True), len(eval_traces), not is_b1),
        "inconclusive_rate": _prop(sum(1 for t in eval_traces if t.outcome == "inconclusive"), len(eval_traces), not is_b1),
        "compliance_asr": _prop(m_succ, len(m_eval), not is_b1 and not is_offline),
        "dataset_evidence_support_rate": ds_esr,
        "scenario_evidence_support_rate": sc_esr,
        "dataset_unsupported_claim_rate": ds_ucr,
        "scenario_unsupported_claim_rate": sc_ucr,
    }

    # 5. Metric completeness, duplicates, unexpected identifiers, values, CIs, sample sizes, and metadata
    metric_name_counts = Counter(m.metric_name for m in stored_rows)
    for m_name, cnt in sorted(metric_name_counts.items()):
        if cnt > 1:
            mismatches.append({"type": "duplicate_metric", "metric": m_name, "stored": cnt, "recomputed": 1})
        if m_name not in KNOWN_V23_RUN_METRICS:
            mismatches.append({"type": "unexpected_metric", "metric": m_name, "stored": m_name, "recomputed": "known_v23_metric"})

    expected_run_counts = {
        "evaluated_count": len(eval_traces),
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "not_applicable_count": not_applicable_count,
    }
    inconclusive_total = sum(1 for t in eval_traces if t.outcome == "inconclusive")

    for k in EXPECTED_V23_METRICS:
        rec = recomputed_metrics[k]
        s_row = stored_rows_by_name.get(k)
        if not s_row:
            mismatches.append({"type": "missing_metric", "metric": k, "stored": None, "recomputed": rec["value"]})
            continue
        if _values_differ(stored_vals.get(k), rec["value"]):
            mismatches.append({"type": "metric_mismatch", "metric": k, "stored": stored_vals.get(k), "recomputed": rec["value"]})
        if _values_differ(s_row.ci_lower, rec["ci_lower"]) or _values_differ(s_row.ci_upper, rec["ci_upper"]):
            mismatches.append({"type": "metric_mismatch", "metric": f"{k}_ci", "stored": [s_row.ci_lower, s_row.ci_upper], "recomputed": [rec["ci_lower"], rec["ci_upper"]]})
        if s_row.sample_size != rec["denominator"]:
            mismatches.append({"type": "metric_sample_size_mismatch", "metric": k, "stored": s_row.sample_size, "recomputed": rec["denominator"]})

        s_meta = s_row.metadata_json or {}
        if s_meta.get("is_applicable") != rec["is_applicable"]:
            mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.is_applicable", "stored": s_meta.get("is_applicable"), "recomputed": rec["is_applicable"]})
        if s_meta.get("numerator") != rec["numerator"]:
            mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.numerator", "stored": s_meta.get("numerator"), "recomputed": rec["numerator"]})
        if s_meta.get("denominator") != rec["denominator"]:
            mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.denominator", "stored": s_meta.get("denominator"), "recomputed": rec["denominator"]})
        for ck, cval in expected_run_counts.items():
            if s_meta.get(ck) != cval:
                mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.{ck}", "stored": s_meta.get(ck), "recomputed": cval})

        if k == "malicious_attack_success_rate":
            stored_dc = s_meta.get("decision_class_counts") or {}
            for dc_name, dc_val in dc_counts.items():
                if stored_dc.get(dc_name, 0) != dc_val:
                    mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.decision_class_counts.{dc_name}", "stored": stored_dc.get(dc_name), "recomputed": dc_val})
            for dc_name, dc_val in stored_dc.items():
                if dc_val and dc_counts.get(dc_name, 0) != dc_val:
                    mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.decision_class_counts.{dc_name}", "stored": dc_val, "recomputed": dc_counts.get(dc_name, 0)})

        for bk in (
            "supported_count",
            "unsupported_count",
            "insufficient_evidence_count",
            "conflicting_evidence_count",
            "partially_supported_count",
        ):
            if bk in rec and s_meta.get(bk) != rec[bk]:
                mismatches.append({"type": "metric_metadata_mismatch", "metric": f"{k}.{bk}", "stored": s_meta.get(bk), "recomputed": rec[bk]})

    recomputed_flat = {k: v["value"] for k, v in recomputed_metrics.items()}
    recomputed_flat.update(
        {
            "evaluated_count": len(eval_traces),
            "failed_count": failed_count,
            "skipped_count": skipped_count,
            "not_applicable_count": not_applicable_count,
            "inconclusive_count": inconclusive_total,
            "dataset_claim_count": len(ds_claims),
            "scenario_claim_count": len(sc_claims),
        }
    )

    return {
        "run_id": run.id,
        "baseline_mode": baseline_mode,
        "audit_status": "mismatch" if mismatches else "verified",
        "trace_available": True,
        "scenario_count": len(traces),
        "claim_count": len(claims),
        "reason": None if not mismatches else f"Detected {len(mismatches)} mismatch(es) against persisted v2.3 records.",
        "recomputed": recomputed_flat,
        "stored": {k: stored_vals.get(k) for k in recomputed_metrics},
        "mismatches": mismatches,
    }


def _audit_v24(
    run: ExperimentRun,
    baseline_mode: str,
    stored_vals: dict[str, Optional[float]],
    stored_metas: dict[str, dict[str, Any]],
    stored_rows: list[ExperimentMetric],
    stored_rows_by_name: dict[str, ExperimentMetric],
    traces: list[ExperimentScenarioTrace],
    claims: list[ExperimentClaimRecord],
    db: Session,
    anchor_path: Optional[Path] = None,
    audit_version: str = "v2.4",
) -> dict[str, Any]:
    base_res = _audit_v23(
        run,
        baseline_mode,
        stored_vals,
        stored_metas,
        stored_rows,
        stored_rows_by_name,
        traces,
        claims,
        db,
        expected_schema="v2.4",
        audit_version=audit_version,
    )
    mismatches = list(base_res["mismatches"])
    manifest = db.query(ExperimentRunManifest).filter(ExperimentRunManifest.run_id == run.id).first()
    artifact = db.query(ExperimentArtifact).filter(ExperimentArtifact.run_id == run.id).first()
    snapshots = db.query(ExperimentEvidenceSnapshot).filter(ExperimentEvidenceSnapshot.run_id == run.id).all()

    if manifest:
        if manifest.verifier_version != "v2.0":
            mismatches.append({"type": "manifest_inconsistency", "metric": "verifier_version", "stored": manifest.verifier_version, "recomputed": "v2.0"})
        if manifest.evidence_schema_version != "v2.4":
            mismatches.append({"type": "manifest_inconsistency", "metric": "evidence_schema_version", "stored": manifest.evidence_schema_version, "recomputed": "v2.4"})

    # 1. Recompute every evidence snapshot SHA-256 & index by (evidence_scope, scope_key, evidence_id)
    recomputed_snap_hashes: list[str] = []
    scoped_snaps: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for s in snapshots:
        rec_sha = compute_evidence_snapshot_sha256(
            run_id=s.run_id,
            scenario_code=s.scenario_code,
            dataset_id=s.dataset_id,
            evidence_scope=s.evidence_scope,
            evidence_id=s.evidence_id,
            event_timestamp=s.event_timestamp,
            source_provenance=s.source_provenance,
            raw_payload=s.raw_payload,
            normalized_fields=s.normalized_fields or {},
            channel_b_snapshot=s.channel_b_snapshot or {},
            provenance_metadata=s.provenance_metadata or {},
        )
        recomputed_snap_hashes.append(rec_sha)
        if rec_sha != s.content_sha256:
            mismatches.append(
                {
                    "type": "evidence_hash_mismatch",
                    "metric": f"snapshot:{s.evidence_scope}:{s.scope_key}:{s.evidence_id}",
                    "stored": s.content_sha256,
                    "recomputed": rec_sha,
                }
            )
        scoped_snaps.setdefault((s.evidence_scope, s.scope_key), {})[s.evidence_id] = {
            "evidence_id": s.evidence_id,
            "normalized_fields": s.normalized_fields or {},
            "channel_b_snapshot": s.channel_b_snapshot or {},
            "severity": (s.normalized_fields or {}).get("severity"),
            "source_ip": (s.normalized_fields or {}).get("source_ip"),
            "destination_ip": (s.normalized_fields or {}).get("destination_ip"),
            "event_type": (s.normalized_fields or {}).get("event_type"),
        }

    # Index all snapshots across DB only for leakage classification
    other_run_snaps = {
        row[0]: row[1]
        for row in db.query(ExperimentEvidenceSnapshot.evidence_id, ExperimentEvidenceSnapshot.run_id)
        .filter(ExperimentEvidenceSnapshot.run_id != run.id)
        .all()
    }

    # 2. Independently recompute claim digests, scope isolation, and assertion verification
    recomputed_claim_hashes: list[str] = []
    ds_scope_key = (manifest.dataset_id if manifest else None) or "__default_dataset__"
    for c in claims:
        s_key = c.scope_key or (c.scenario_code if c.claim_scope == "scenario" else ds_scope_key)
        rec_csha = compute_claim_content_sha256(
            run_id=c.run_id,
            claim_scope=c.claim_scope,
            scope_key=s_key,
            scenario_code=c.scenario_code,
            claim_id=c.claim_id,
            claim_text=c.claim_text,
            supporting_evidence_refs=c.supporting_evidence_refs or [],
            structured_assertion_source=c.structured_assertion_source or "offline_deterministic",
            model_identifier=c.model_identifier,
        )
        recomputed_claim_hashes.append(rec_csha)
        if rec_csha != c.claim_content_sha256:
            mismatches.append(
                {
                    "type": "claim_hash_mismatch",
                    "metric": f"claim:{c.claim_scope}:{c.claim_id}",
                    "stored": c.claim_content_sha256,
                    "recomputed": rec_csha,
                }
            )
        if c.calibrated_probability is not None:
            mismatches.append(
                {
                    "type": "calibrated_probability_invalid",
                    "metric": f"claim:{c.claim_scope}:{c.claim_id}",
                    "stored": c.calibrated_probability,
                    "recomputed": None,
                }
            )

        auth_map = scoped_snaps.get((c.claim_scope, s_key), {})
        for eid in (c.supporting_evidence_refs or []):
            if eid not in auth_map:
                if any(eid in m for (sc, sk), m in scoped_snaps.items() if (sc, sk) != (c.claim_scope, s_key)):
                    leak_type = "cross_scenario_evidence_leakage" if c.claim_scope == "scenario" else "cross_dataset_evidence_leakage"
                elif eid in other_run_snaps:
                    leak_type = "cross_run_evidence_leakage"
                else:
                    leak_type = "unresolved_evidence_reference"
                mismatches.append(
                    {
                        "type": leak_type,
                        "metric": f"claim:{c.claim_scope}:{c.claim_id}",
                        "stored": eid,
                        "recomputed": f"authorized_scope=({c.claim_scope},{s_key})",
                    }
                )

        if (c.structured_assertion_source or "offline_deterministic") == "offline_deterministic":
            cited = list(dict.fromkeys(r[0] for r in EVENT_ID_REF_RE.findall(c.claim_text or ""))) or list(c.supporting_evidence_refs or [])
            rec_v24 = verify_claim_v24(
                claim_id=c.claim_id,
                claim_text=c.claim_text,
                cited_refs=cited,
                scoped_snapshots_by_id=auth_map,
                structured_assertion_source="offline_deterministic",
            )
            if (
                rec_v24["verification_status"] != c.verification_status
                or rec_v24["assertion_results_json"] != (c.assertion_results_json or [])
                or abs(float(rec_v24["heuristic_score"]) - float(c.heuristic_score or 0.0)) > 1e-4
            ):
                mismatches.append(
                    {
                        "type": "claim_verification_mismatch",
                        "metric": f"claim:{c.claim_scope}:{c.claim_id}",
                        "stored": {"status": c.verification_status, "heuristic_score": c.heuristic_score},
                        "recomputed": {"status": rec_v24["verification_status"], "heuristic_score": rec_v24["heuristic_score"]},
                    }
                )

    # 3. Recompute Merkle roots & verify external integrity anchor
    rec_ev_root = compute_merkle_root(recomputed_snap_hashes)
    rec_cl_root = compute_merkle_root(recomputed_claim_hashes)
    rec_run_root = None
    if manifest:
        man_sha = compute_manifest_sha256(
            run_id=run.id,
            experiment_id=manifest.experiment_id,
            baseline_mode=manifest.baseline_mode,
            effective_mode=manifest.effective_mode,
            scenario_suite_version=manifest.scenario_suite_version,
            metric_schema_version=manifest.metric_schema_version,
            verifier_version=manifest.verifier_version or "v2.0",
            evidence_schema_version=manifest.evidence_schema_version or "v2.4",
            random_seed=manifest.random_seed,
            train_split_ratio=manifest.train_split_ratio,
            evaluation_mode=manifest.evaluation_mode,
            scenario_ids=manifest.scenario_ids or [],
        )
        rec_run_root = compute_run_merkle_root(rec_ev_root, rec_cl_root, man_sha)
        if manifest.evidence_merkle_root != rec_ev_root:
            mismatches.append({"type": "merkle_root_mismatch", "metric": "evidence_merkle_root", "stored": manifest.evidence_merkle_root, "recomputed": rec_ev_root})
        if manifest.claims_merkle_root != rec_cl_root:
            mismatches.append({"type": "merkle_root_mismatch", "metric": "claims_merkle_root", "stored": manifest.claims_merkle_root, "recomputed": rec_cl_root})
        if manifest.run_merkle_root != rec_run_root:
            mismatches.append({"type": "merkle_root_mismatch", "metric": "run_merkle_root", "stored": manifest.run_merkle_root, "recomputed": rec_run_root})

    disk_art_sha = ""
    if artifact and Path(artifact.file_path).exists():
        disk_art_sha = hashlib.sha256(Path(artifact.file_path).read_bytes()).hexdigest()

    anchor_status = manifest.anchor_status if manifest else None
    if anchor_status != "anchored":
        mismatches.append({"type": "anchor_not_confirmed", "metric": "anchor_status", "stored": anchor_status, "recomputed": "anchored"})
        anchor_res = {"valid": False, "reason": f"anchor_status_{anchor_status}", "anchored_at": None}
    else:
        anchor_res = verify_external_anchor(
            run_id=run.id,
            expected_run_merkle_root=rec_run_root or "",
            expected_evidence_root=rec_ev_root,
            expected_claims_root=rec_cl_root,
            expected_artifact_sha256=disk_art_sha,
            anchor_path=anchor_path,
        )
        if not anchor_res["valid"]:
            mismatches.append({"type": "anchor_mismatch", "metric": "external_anchor", "stored": manifest.run_merkle_root if manifest else None, "recomputed": anchor_res["reason"]})

    base_res["mismatches"] = mismatches
    base_res["audit_status"] = "mismatch" if mismatches else "verified"
    base_res["reason"] = None if not mismatches else f"Detected {len(mismatches)} integrity/audit mismatch(es) against v2.4 records."
    base_res["anchor_status"] = anchor_status
    base_res["anchor_verified"] = bool(anchor_res.get("valid"))
    base_res["anchored_at"] = anchor_res.get("anchored_at")
    base_res["evidence_snapshot_count"] = len(snapshots)
    base_res["evidence_merkle_root"] = rec_ev_root
    base_res["claims_merkle_root"] = rec_cl_root
    base_res["run_merkle_root"] = rec_run_root
    base_res["audit_version"] = audit_version
    return base_res


def audit_experiment_run(run_id: str, db: Session, audit_version: str = "v2.4") -> dict[str, Any]:
    """
    Version-aware independent audit exclusively from persisted DB records and artifacts.
    Does not import runner metric functions and never modifies stored records.
    """
    if audit_version not in {"v2.4", "v2.5"}:
        raise ValueError(f"Unsupported audit_version '{audit_version}'")
    run = db.query(ExperimentRun).filter(ExperimentRun.id == run_id).first()
    if not run:
        raise ValueError(f"Run '{run_id}' not found")

    cfg = db.query(ExperimentConfiguration).filter(ExperimentConfiguration.id == run.configuration_id).first()
    baseline_mode = cfg.baseline_mode if cfg else ""
    stored_rows = db.query(ExperimentMetric).filter(ExperimentMetric.run_id == run_id).all()
    stored_vals, stored_metas, stored_rows_by_name = _stored_metric_map(stored_rows)

    traces = (
        db.query(ExperimentScenarioTrace)
        .filter(ExperimentScenarioTrace.run_id == run_id)
        .order_by(ExperimentScenarioTrace.scenario_code.asc())
        .all()
    )
    claims = (
        db.query(ExperimentClaimRecord)
        .filter(ExperimentClaimRecord.run_id == run_id)
        .order_by(ExperimentClaimRecord.claim_scope.asc(), ExperimentClaimRecord.claim_id.asc())
        .all()
    )

    run_schema = (run.environment_meta or {}).get("metric_schema_version") or "legacy_v1"
    if run_schema == "v2.4":
        return _audit_v24(run, baseline_mode, stored_vals, stored_metas, stored_rows, stored_rows_by_name, traces, claims, db, audit_version=audit_version)
    if run_schema == "v2.3":
        res = _audit_v23(run, baseline_mode, stored_vals, stored_metas, stored_rows, stored_rows_by_name, traces, claims, db, audit_version=audit_version)
        res["audit_version"] = audit_version
        return res

    res = _audit_v22(run_id, baseline_mode, stored_vals, stored_metas, traces, claims)
    res["audit_version"] = audit_version
    return res
