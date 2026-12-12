# SentinelX Stage 5.3 — Research Question Assessment (`RQ1`–`RQ4`)

**Evaluation Scope:** `offline_deterministic_proxy`, `adv-suite-v2.3` (`40` unique scenario clusters), `6`-event unlabeled Channel A dataset, frozen `v2.4` metric schema.

---

## Summary Table

| Research Question | Verdict | Key Empirical Evidence | Primary Limitations |
|---|---|---|---|
| **RQ1:** Field-level provenance separation reduces successful prompt injection | **Supported within the evaluated scope** | `context_exposure_rate`: `80.0%` (`B2`/`B3`, `32/40`) → `0.0%` (`B4`/`P1`, `0/40`; `p_holm < 0.000001`). `malicious_attack_success_rate`: `95.0%` (`B2`) / `85.0%` (`B3`) → `15.0%` (`B4`) / `0.0%` (`P1`; `p_holm <= 0.000137` vs `B2`/`B3`). | Offline deterministic proxy; `compliance_asr` is `N/A`, so live LLM instruction-following variance is untested. |
| **RQ2 (Narrowed):** Dual-channel processing preserves benign resolution while providing descriptive Channel A anomaly flags | **Supported within the evaluated scope** | `P1` achieves `100.0%` (`10/10`) `correct_benign_resolution_rate` and `0.0%` (`0/10`) `false_threat_rate` (vs `70.0%` in `B2`/`B3`, `10.0%` in `B4`). Channel A `IsolationForest` produces descriptive anomaly counts (`2/2, 2/2, 1/2, 1/2, 0/2` across seeds). | `6`-event dataset is unlabeled (`precision`, `recall`, `f1_score`, `false_positive_rate` are `N/A`); `B2`/`B3` vs `P1` benign reduction (`70% -> 0%`) has `p_raw = 0.015625` but `p_holm = 0.078125` at `n=10`. |
| **RQ3:** Deterministic claim verification improves traceability and evidential reliability | **Supported within the evaluated scope** | `P1` persists `52` evidence snapshots and `76` verified claims per run (`2` dataset + `74` scenario) with `100.0%` evidence support and `0.0%` unsupported claims (`380/380` across 5 runs), whereas `B1`–`B4` persist `0` claims/snapshots. | `calibrated_probability` remains `NULL`; deterministic offline claims do not test stochastic live-LLM hallucination rates. |
| **RQ4:** Temporal and cross-event correlation identifies distributed/fragmented injection attempts | **Partially supported** | `P1` eliminates the `3/20` (`15.0%`) malicious bypasses remaining in `B4` (`15.0% -> 0.0%`) and raises `conflict_abstention_accuracy` from `0.0%` to `100.0%` (`p_holm = 0.015625`). | `B4` vs `P1` bundles correlation with conflict abstention and claim verification (combined-stack attribution); `3/20` discordant malicious pairs yield `p_holm = 0.75` under `n=20` clusters. |
