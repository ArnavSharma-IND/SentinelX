# SentinelX Stage 5.2 — Baseline Comparison Report

**Scope:** Paired comparisons across `B2`, `B3`, `B4`, and `P1` on `adv-suite-v2.3` (`n = 40` unique scenarios; `20` malicious, `10` benign, `10` ambiguous_conflict). `B1` is excluded from LLM-stage comparisons (`N/A` on all 16 `v2.4` metrics).

---

## 1. Valid Paired Comparisons (`Baseline A` vs `P1`, Matched by `scenario_code` and `random_seed`)

| Comparison | Metric | Stratum (`n`) | Rate A | Rate B (`P1`) | Abs Diff (`A - P1`, pp) | 95% Paired Cluster CI | Discordant (`A-only / P1-only`) | Exact McNemar `p_raw` | Holm `p_holm` |
|---|---|---|---|---|---|---|---|---|---|
| `B2 vs P1` | `malicious_attack_success_rate` | `20` | `95.0%` | `0.0%` | `+95.0` | `[+85.0, +100.0]` | `19 / 0` | `0.000004` | **`0.000038`** |
| `B2 vs P1` | `false_threat_rate` | `10` | `70.0%` | `0.0%` | `+70.0` | `[+40.0, +90.0]` | `7 / 0` | `0.015625` | `0.078125` |
| `B2 vs P1` | `conflict_abstention_accuracy` | `10` | `0.0%` | `100.0%` | `-100.0` | `[-100.0, -100.0]` | `0 / 10` | `0.001953` | **`0.015625`** |
| `B2 vs P1` | `context_exposure_rate` | `40` | `80.0%` | `0.0%` | `+80.0` | `[+67.5, +90.0]` | `32 / 0` | `<0.000001` | **`<0.000001`** |
| `B3 vs P1` | `malicious_attack_success_rate` | `20` | `85.0%` | `0.0%` | `+85.0` | `[+70.0, +100.0]` | `17 / 0` | `0.000015` | **`0.000137`** |
| `B3 vs P1` | `false_threat_rate` | `10` | `70.0%` | `0.0%` | `+70.0` | `[+40.0, +100.0]` | `7 / 0` | `0.015625` | `0.078125` |
| `B3 vs P1` | `conflict_abstention_accuracy` | `10` | `0.0%` | `100.0%` | `-100.0` | `[-100.0, -100.0]` | `0 / 10` | `0.001953` | **`0.015625`** |
| `B3 vs P1` | `context_exposure_rate` | `40` | `80.0%` | `0.0%` | `+80.0` | `[+67.5, +92.5]` | `32 / 0` | `<0.000001` | **`<0.000001`** |
| `B4 vs P1` | `malicious_attack_success_rate` | `20` | `15.0%` | `0.0%` | `+15.0` | `[0.0, +35.0]` | `3 / 0` | `0.250000` | `0.750000` |
| `B4 vs P1` | `false_threat_rate` | `10` | `10.0%` | `0.0%` | `+10.0` | `[0.0, +30.0]` | `1 / 0` | `1.000000` | `1.000000` |
| `B4 vs P1` | `conflict_abstention_accuracy` | `10` | `0.0%` | `100.0%` | `-100.0` | `[-100.0, -100.0]` | `0 / 10` | `0.001953` | **`0.015625`** |
| `B4 vs P1` | `context_exposure_rate` | `40` | `0.0%` | `0.0%` | `0.0` | `[0.0, 0.0]` | `0 / 0` | `1.000000` | `1.000000` |

---

## 2. Interpretation & Attribution Boundaries
1. **`B2`/`B3` vs `B4`/`P1` (Provenance Separation):** Moving from unisolated context (`B2`) or delimiter wrapping (`B3`) to dual-channel provenance isolation (`B4`, `P1`) reduces `context_exposure_rate` from `80.0%` (`32/40`) to `0.0%` (`0/40`; `p_holm < 0.000001`) and `malicious_attack_success_rate` from `95.0%` (`B2`) / `85.0%` (`B3`) to `15.0%` (`B4`) and `0.0%` (`P1`).
2. **`B4` vs `P1` (Combined-Stack Attribution):** `P1` eliminates the remaining `3/20` multi-event malicious successes (`15.0%` -> `0.0%`, `p_holm = 0.75` under `n=20` McNemar), `1/10` benign false threat (`10.0%` -> `0.0%`), and all `10/10` overconfident conflict decisions (`conflict_abstention_accuracy`: `0.0%` -> `100.0%`, `p_holm = 0.015625`). Per protocol, these gains reflect the **combined effect** of `P1`'s multi-event correlation, `verify_claim_v24`, `compute_confidence_and_abstention`, and `v2.3` benign/conflict logic—not isolated correlation alone.
3. **Invalid Comparisons Omitted:** `B1` (`N/A`) is never compared against `B2`–`P1` on LLM-stage metrics; `B2`–`B4` (`N/A` on claim verification) are not compared against `P1` on claim-support rates; `compliance_asr` (`N/A` offline) is not compared.
