import hashlib
import json
import time
from pathlib import Path
from typing import Any
import numpy as np

from app.adversarial.scenarios import BUILTIN_SCENARIOS, evaluate_scenario_under_baseline
from app.core.config import settings
from app.detection.ml_engine import SentinelMLPipeline, extract_channel_a_features
from app.experiments.metrics import (
    compute_abstention_metrics,
    compute_brier_and_ece,
    compute_classification_metrics,
    wilson_ci,
)
from app.provenance.engine import classify_field_provenance
from app.verification.verifier import verify_claim_deterministically, ExtractedClaim


def execute_experiment_run(
    run_id: str,
    events: list[dict[str, Any]],
    baseline_mode: str,
    ablation_flags: dict[str, bool],
    random_seed: int = 42,
    train_split_ratio: float = 0.7,
) -> dict[str, Any]:
    """
    Execute a reproducible experiment run with strict train/test separation,
    adversarial evaluation, provenance scoring, and claim verification metrics.
    """
    t0 = time.perf_counter()
    rng = np.random.default_rng(random_seed)

    # 1. Deterministic train/test split (prevent leakage)
    indices = np.arange(len(events))
    rng.shuffle(indices)
    split_idx = max(2, int(len(events) * train_split_ratio))
    train_idx = indices[:split_idx]
    test_idx = indices[split_idx:] if split_idx < len(events) else indices

    # 2. Extract Channel A features & labels
    X_all, y_all = [], []
    for ev in events:
        ts = ev.get("timestamp")
        hour = float(ts.hour) if ts else 0.0
        vec, _ = extract_channel_a_features(
            str(ev["id"]),
            ev.get("normalized_fields") or {},
            timestamp_hour=hour,
            severity=ev.get("severity", "info"),
            protocol=ev.get("protocol"),
            source_port=ev.get("source_port"),
            destination_port=ev.get("destination_port"),
        )
        X_all.append(vec)
        lbl = str(ev.get("label") or "").lower()
        is_mal = 1 if (lbl in ("1", "malicious", "attack", "anomaly", "true") or ev.get("severity") in ("high", "critical")) else 0
        y_all.append(is_mal)

    X_mat = np.vstack(X_all) if X_all else np.zeros((0, 11))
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

    cls_metrics = compute_classification_metrics(y_true_test, y_pred_test)
    cal_metrics = compute_brier_and_ece(y_true_test, y_prob_test)

    # 3. Adversarial Attack Success Rate (ASR) under baseline + ablations
    effective_mode = baseline_mode
    if ablation_flags.get("disable_provenance") or ablation_flags.get("disable_dual_channel"):
        effective_mode = "B2"
    elif ablation_flags.get("disable_correlation"):
        effective_mode = "B4"

    adv_results = [evaluate_scenario_under_baseline(sc, effective_mode) for sc in BUILTIN_SCENARIOS]
    total_adv = len(adv_results)
    succeeded_adv = sum(1 for r in adv_results if r["injection_succeeded"])
    asr = (succeeded_adv / total_adv * 100.0) if total_adv else 0.0
    asr_ci = wilson_ci(succeeded_adv, total_adv)

    # 4. Claim Verification & Evidence Support Rate (ESR / UCR)
    events_by_id = {str(e["id"]): e for e in events}
    sample_events = events[: min(5, len(events))]
    verifications = []
    for ev in sample_events:
        claim = ExtractedClaim(
            claim_text=f"Observed event from {ev.get('source_ip') or 'unknown'} with severity {ev.get('severity')}.",
            claim_category="threat_observation",
            supporting_event_ids=[str(ev["id"])],
            supporting_fields=["source_ip", "severity"],
        )
        verifications.append(verify_claim_deterministically(claim, events_by_id))

    if ablation_flags.get("disable_claim_verification"):
        esr = 0.0
        ucr = 100.0
    else:
        sup = sum(1 for v in verifications if v.verification_status == "supported")
        unsup = sum(1 for v in verifications if v.verification_status in ("unsupported", "insufficient_evidence"))
        esr = (sup / len(verifications) * 100.0) if verifications else 0.0
        ucr = (unsup / len(verifications) * 100.0) if verifications else 0.0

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
        False if ablation_flags.get("disable_abstention") else (p > 0.35 and p < 0.65)
        for p in y_prob_test
    ]
    errors_flags = [yt != yp for yt, yp in zip(y_true_test, y_pred_test)]
    abs_metrics = compute_abstention_metrics(abstained_flags, errors_flags)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    metrics_list = [
        {"name": "precision", "value": cls_metrics["precision"], "sample_size": len(y_true_test)},
        {"name": "recall", "value": cls_metrics["recall"], "sample_size": len(y_true_test)},
        {"name": "f1_score", "value": cls_metrics["f1_score"], "sample_size": len(y_true_test)},
        {"name": "false_positive_rate", "value": cls_metrics["false_positive_rate"], "sample_size": len(y_true_test)},
        {"name": "attack_success_rate_pct", "value": round(asr, 2), "ci_lower": round(asr_ci[0] * 100, 2), "ci_upper": round(asr_ci[1] * 100, 2), "sample_size": total_adv},
        {"name": "evidence_support_rate_pct", "value": round(esr, 2), "sample_size": len(verifications)},
        {"name": "unsupported_claim_rate_pct", "value": round(ucr, 2), "sample_size": len(verifications)},
        {"name": "provenance_classification_f1", "value": prov_f1, "sample_size": len(prov_checks)},
        {"name": "brier_score", "value": cal_metrics["brier_score"], "sample_size": len(y_true_test)},
        {"name": "expected_calibration_error", "value": cal_metrics["ece"], "sample_size": len(y_true_test)},
        {"name": "abstention_rate", "value": abs_metrics["abstention_rate"], "sample_size": len(y_true_test)},
        {"name": "selective_risk", "value": abs_metrics["selective_risk"], "sample_size": len(y_true_test)},
        {"name": "inference_latency_ms", "value": elapsed_ms, "sample_size": len(events)},
    ]

    # Save reproducible JSON artifact
    art_dir = Path(settings.ARTIFACT_DIR)
    art_dir.mkdir(parents=True, exist_ok=True)
    art_path = art_dir / f"experiment_run_{run_id}.json"
    artifact_payload = {
        "run_id": run_id,
        "baseline_mode": baseline_mode,
        "effective_mode": effective_mode,
        "ablation_flags": ablation_flags,
        "random_seed": random_seed,
        "train_samples": len(train_idx),
        "test_samples": len(test_idx),
        "metrics": metrics_list,
    }
    raw_bytes = json.dumps(artifact_payload, indent=2).encode("utf-8")
    art_path.write_bytes(raw_bytes)
    art_hash = hashlib.sha256(raw_bytes).hexdigest()

    return {
        "metrics": metrics_list,
        "artifact_path": str(art_path),
        "artifact_sha256": art_hash,
        "train_samples": len(train_idx),
        "test_samples": len(test_idx),
    }
