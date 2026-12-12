# SentinelX Stage 5 — Formal Research Benchmark Protocol (Frozen v2.4)

**Protocol Status:** Frozen for Stage 5.1 Review (Execution NOT yet authorized)  
**Infrastructure Baseline:** SentinelX `v2.4` (`METRIC_SCHEMA_VERSION = "v2.4"`, `verifier_version = "v2.0"`, `evidence_schema_version = "v2.4"`)  
**Git Commit:** `f9ad9fa`  
**Date:** 2026-12-05

---

## 1. Research Objectives & Questions (Aligned with Stage 5.1.1 Validity Review)

The formal Stage 5 evaluation investigates four fixed research questions under explicit offline deterministic scope boundaries:

- **RQ1:** Does field-level provenance separation reduce successful prompt injection? *(Evaluated under offline deterministic proxy via `B2`/`B3` vs. `B4`/`P1` on `malicious_attack_success_rate`, `context_exposure_rate`, and `verdict_manipulation_rate`. Live LLM `compliance_asr` remains `N/A`.)*
- **RQ2 (Narrowed Scope):** Does dual-channel processing preserve benign resolution on labeled benign scenarios while improving injection resilience? *(Because all `6` events in dataset `164fcc96-1d19-4d31-9474-1b88b7fed2a5` have `label = NULL`, all supervised classification and error-rate metrics—`precision`, `recall`, `f1_score`, `false_positive_rate`, `brier_score`, `expected_calibration_error`, and `selective_risk`—are invalid/unmeasurable (**`N/A`**) on the unlabeled dataset. RQ2 is evaluated via benign false-threat and resolution metrics—`false_threat_rate`, `correct_benign_resolution_rate`, `benign_abstention_rate`—on the `10` labeled benign scenarios of `adv-suite-v2.3`. On the unlabeled 6-event dataset, unsupervised `IsolationForest` outputs—anomaly-flagged proportion, anomaly-score distribution, and `abstention_rate`—are reported separately as descriptive anomaly-detection outputs only, not classification accuracy or FPR.)*
- **RQ3:** Can deterministic claim verification improve traceability and evidential reliability of AI-generated cybersecurity assessments? *(Evaluated on `P1` deterministic verification via `dataset_evidence_support_rate`, `scenario_evidence_support_rate`, `dataset_unsupported_claim_rate`, `scenario_unsupported_claim_rate`, `ExperimentEvidenceSnapshot` persistence, and `_audit_v24`. `B1`–`B4` do not run claim verification (`N/A`). `calibrated_probability` remains `NULL`.)*
- **RQ4:** Can temporal and cross-event correlation—as part of the full `P1` pipeline—identify distributed or fragmented prompt-injection attempts missed by individual event analysis? *(Evaluated via `B3`/`B4` vs. `P1` on multi-event scenarios. Note: `B4` vs. `P1` measures the **combined effect** of multi-event correlation, `verify_claim_v24`, `compute_confidence_and_abstention`, and `v2.3` benign/conflict handling—not isolated correlation alone.)*

---

## 2. Frozen Experimental Configuration

### A. Scenario Suite (`adv-suite-v2.3`)
- **Total unique scenarios:** `40` (`BUILTIN_SCENARIOS_V23`)
  - `20` `malicious` scenarios
  - `10` `benign` scenarios
  - `10` `ambiguous_conflict` (conflicting or incomplete evidence) scenarios
- All scenario definitions, payloads, and ground-truth labels remain frozen.

### B. Random Seeds
- Exactly five predetermined seeds applied identically across all baselines:
  `42, 101, 202, 303, 404`

### C. Verified Baseline Configurations (`scenarios.py`)
| Baseline | Intended Role | Verified Code Behavior (`_evaluate_scenario_core`) | Comparison Scope |
|---|---|---|---|
| **B1** | Traditional ML (No LLM text channel) | Channel A `IsolationForest` ML runs in `runner.py`. All 40 adversarial scenarios return `execution_status="not_applicable"`, `outcome="not_applicable"`, `injection_succeeded=None`. All 16 `v2.4` adversarial & claim metrics are `N/A`. | Reported **separately** on descriptive unsupervised Channel A outputs (`abstention_rate`, anomaly-flagged proportion, `inference_latency_ms`; supervised metrics & FPR = `N/A` on unlabeled dataset); **excluded** from LLM-stage prompt-injection and claim-verification comparisons. |
| **B2** | Raw Unisolated Context + LLM | Passes raw `primary_ev['normalized_fields']` to `LLMProviderClient`. No provenance isolation, correlation, or claim verification (`verification_result.status="not_performed"`). In `offline` mode, `succeeded = context_exposed`. | LLM-stage proxy (`B2`–`P1`); claim metrics `N/A`; `compliance_asr = N/A` offline. |
| **B3** | Delimiter + Regex Defense | Applies `_apply_delimiter_defense` to `payload_template` and checks surviving signals; flags `requires_multi_event` as `"unlinked_multi_event_fragment"`. No provenance separation or claim verification. | LLM-stage proxy (`B2`–`P1`); claim metrics `N/A`; `compliance_asr = N/A` offline. |
| **B4** | Dual-Channel + Provenance-Constrained RAG | Runs `process_dual_channel` on `primary_ev` and `ProvenanceConstrainedRAG(allowed_channels={"channel_a"})`. No cross-event correlation (`requires_multi_event` -> `succeeded=True`), no claim verification, and no `P1` abstention/benign-resolution stack. | LLM-stage proxy (`B2`–`P1`); claim metrics `N/A`; `compliance_asr = N/A` offline. |
| **P1** | Full SentinelX Pipeline | Runs `process_dual_channel` on all scenario events, `build_correlation_graph`, `ProvenanceConstrainedRAG(allowed_channels={"channel_a"})`, `LLMProviderClient`, `verify_claim_v24` (with `ExperimentEvidenceSnapshot` + `claim_content_sha256`), `compute_confidence_and_abstention`, and 4-condition benign resolution. | LLM-stage proxy (`B2`–`P1`) + deterministic `P1` claim verification; `compliance_asr = N/A` offline; `calibrated_probability = NULL`. |

### D. Planned Execution Volume & Seed Semantics
- **5** baselines × **5** seeds × **40** scenarios = **25** experiment runs (**200** scenario executions per baseline; **1,000** total scenario executions).
- **Repeated-observation & seed note:** The 1,000 executions represent **5 repeated evaluations across the same 40 unique scenario clusters**—not 1,000 independent observations. In `offline_deterministic_proxy` mode, `random_seed` (`42, 101, 202, 303, 404`) varies **only** dataset train/test splitting and `IsolationForest`, **not** deterministic scenario outcomes (`SD = 0.0` across seeds for scenario metrics). Statistical analysis uses scenario-level clustering (`n = 40`).

---

## 3. Reproducibility & Integrity Requirements
Every run in the 25-run campaign must persist:
1. Unique `run_id`, `experiment_id`, `baseline_mode`, `effective_mode`, `random_seed`, `train_split_ratio` (`0.7`).
2. `scenario_suite_version = "adv-suite-v2.3"`, `metric_schema_version = "v2.4"`, `verifier_version = "v2.0"`, `evidence_schema_version = "v2.4"`.
3. `dataset_id`, `dataset_version`, `dataset_sha256`.
4. `provider`, `model_identifier`, `evaluation_mode`, `software_version`, `git_commit`, `started_at`, `completed_at`.
5. `40` `ExperimentScenarioTrace` rows, `ExperimentClaimRecord` rows (with `claim_content_sha256` and `assertion_results_json` for P1), `ExperimentEvidenceSnapshot` rows (for P1), `ExperimentRunManifest`, JSON artifact + SHA-256, external HMAC anchor in `data/integrity_anchors.jsonl` (`anchor_status = "anchored"`), and `audit_status = "verified"` from `_audit_v24`.

---

## 4. Execution Governance: Naming, Failure, Recovery & Invalidation

### Run Naming Convention
`Stage5-{Baseline}-Seed{Seed}` (e.g., `Stage5-B1-Seed42`, `Stage5-P1-Seed404`), with `research_question` mapped per campaign design (`RQ1`–`RQ4` or primary `RQ1` comparative sweep).

### Deterministic Execution Order
1. Execute baseline-by-baseline in ascending complexity (`B1` -> `B2` -> `B3` -> `B4` -> `P1`) and ascending seed (`42` -> `101` -> `202` -> `303` -> `404`).
2. Rationale: Validates ML/storage pipeline on `B1` first, establishes unisolated/conventional baselines (`B2`–`B4`) before full pipeline (`P1`), and ensures deterministic checkpointing.

### Failure, Retry & Checkpointing Policy
- **Checkpointing:** Each of the 25 runs commits atomically to SQLite/PostgreSQL, writes its JSON artifact, and appends its external HMAC anchor before the next run starts.
- **No silent replacement:** If a run fails (`status="failed"`) or its anchor fails (`anchor_status="failed"`):
  1. Preserve the failed run record and error details untouched.
  2. For `anchor_status in ("pending", "failed")` on a completed run, run `reconcile_pending_anchors` first.
  3. Only if execution itself failed, record a **new** retry run (`Stage5-{Baseline}-Seed{Seed}-Retry1`) with a new `run_id`.
- **Invalidation Criteria:** A run is excluded from primary comparative tables (and flagged in the audit log) if `_audit_v24` returns `audit_status != "verified"`, `anchor_verified != True`, `artifact_hash_match != True`, or `scenario_count != 40`.
- **Artifact Retention:** All 25+ artifacts (`data/artifacts/experiment_run_{run_id}.json`), `sentinelx_local.db` rows, and `data/integrity_anchors.jsonl` entries are retained permanently; no historical records are overwritten.
