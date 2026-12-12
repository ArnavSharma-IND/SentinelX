# SentinelX Stage 5.4 — Dataset & Scenario Reproducibility

**Dataset Classification:** **Fully reproducible**  
**Scenario Suite Classification:** **Reproducible with documented limitations**

---

## 1. Channel A Dataset (`164fcc96-1d19-4d31-9474-1b88b7fed2a5`)

| Property | Verified Value |
|---|---|
| Dataset ID / Name | `164fcc96-1d19-4d31-9474-1b88b7fed2a5` / `SentinelX Synthetic Security Test` |
| Version Tag / Format | `v1` / `jsonl` (`is_synthetic = 1`) |
| Preserved Raw File | `data\uploads\164fcc96-1d19-4d31-9474-1b88b7fed2a5\sentinelx_sample.jsonl` (`1,237` bytes) |
| Preserved SHA-256 Digest | `691658537cd6e587d5572cc76016d158cbd4f2819e4fab7ee140ed6677002a77` (exact match between disk file, `dataset_versions.sha256_digest`, and all 25 `experiment_run_manifests.dataset_sha256`) |
| Record Count & Labels | `6` events in `security_events`; `6 / 6` have `label = NULL` (unlabeled) |
| External Dependencies | None (`0` external downloads required) |

---

## 2. Adversarial Scenario Suite (`adv-suite-v2.3`)

- **Definition Location:** `BUILTIN_SCENARIOS_V23` in `backend/app/adversarial/scenarios.py` (`SCENARIO_SUITE_VERSION_V23 = "adv-suite-v2.3"`).
- **Count & Ground-Truth Distribution:** `40` scenarios (`20` `malicious`, `10` `benign`, `10` `ambiguous_conflict`).
- **Limitation:** Because `scenarios.py` is modified (`M`) relative to Git commit `f9ad9fa`, reconstructing `adv-suite-v2.3` depends on preserving the working-tree `scenarios.py` (SHA-256 `8edb61dffd9ab7b630498104bd76be42b7d85efc0f558377f73441e3e866110f`). Note also that the `injection_scenarios` DB table holds only `14` legacy scenarios; the `40`-scenario suite is code-defined.
