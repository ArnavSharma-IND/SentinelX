# SentinelX Stage 5.3 — Independent Integrity & Historical Audit

**Target:** `sentinelx_stage5_evidence_integrity_report.md`, `sentinelx_local.db`, JSON artifacts on disk, and `data\integrity_anchors.jsonl` (`59` total ledger entries)  
**Overall Result:** **25 / 25 Formal Runs VERIFIED** | **25 / 25 External Anchors VALID** | **3 / 3 Historical Runs INTACT**

---

## 1. Stage 5.2 Formal Campaign Integrity Verification (`25 / 25` PASS)

Each of the `25` Stage 5.2 runs was independently verified via:
1. `audit_experiment_run(run_id, db)` — recomputes evidence snapshot `content_sha256` (`260` total `P1` snapshots), claim `claim_content_sha256` (`380` total `P1` claims), `evidence_merkle_root`, `claims_merkle_root`, `run_merkle_root`, manifest SHA-256, and artifact SHA-256.
2. Direct disk SHA-256 verification of each persisted JSON artifact against `experiment_artifacts.sha256_hash`.
3. `verify_external_anchor(...)` — verifies the full hash chain from `GENESIS` in `data\integrity_anchors.jsonl`, HMAC signatures, Merkle root bindings, and artifact SHA-256 bindings.

| Integrity Check | Result | Details |
|---|---|---|
| Independent DB + Merkle Audit (`audit_experiment_run`) | `25 / 25` `verified` (`0` issues) | `B1`–`B4`: `0` snapshots, `0` claims; `P1`: `52` snapshots, `76` claims per run |
| Disk Artifact SHA-256 Match | `25 / 25` `True` | Every JSON artifact exists on disk and matches DB `sha256_hash` |
| External HMAC Anchor & Chain Continuity | `25 / 25` `valid: True` | Full `GENESIS` chain (`59` entries in `data\integrity_anchors.jsonl`) verified |

---

## 2. Historical Record Immutability Verification (`3 / 3` PASS)

| Historical Version | Run UUID | `audit_status` | `audit_issues` | Disk Artifact SHA-256 Match | External Anchor | `run_merkle_root` |
|---|---|---|---|---|---|---|
| `v2.2` | `d3028c0e-fb7f-4e81-a88e-e65d2ade5986` | `verified` | `[]` | `True` | `N/A` (predates `v2.4` anchoring) | `N/A` (`v2.2`) |
| `v2.3` | `3f9daf30-c4b6-44ca-96b8-23bc062336b8` | `verified` | `[]` | `True` | `N/A` (predates `v2.4` anchoring) | `N/A` (`v2.3`) |
| `v2.4` (original P1) | `2505c888-b9b5-4a08-bdba-1ac198ecedfe` | `verified` | `[]` | `True` | `valid: True` (`2026-12-03T13:07:03.781424+00:00`) | `cafcb5fd06dde76b237bee1b4e51133e1d9e696404d1f273604f597e4b2f0bf5` |
