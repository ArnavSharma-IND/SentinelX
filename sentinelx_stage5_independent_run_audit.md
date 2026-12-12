# SentinelX Stage 5.3 — Independent Run Audit

**Audit Mode:** Strictly read-only (`sqlite3` URI `?mode=ro` + read-only SQLAlchemy inspection)  
**Target:** All `25` Stage 5.2 formal benchmark runs in `sentinelx_local.db`  
**Result:** **25 / 25 PASS** (`0` missing runs, `0` missing manifests, `0` trace count or distribution mismatches)

---

## 1. Campaign Structural Verification

| Check | Expected | Observed in DB | Status |
|---|---|---|---|
| Total Formal Runs | `25` | `25` | **PASS** |
| Baselines (`5` runs each) | `B1, B2, B3, B4, P1` | `B1` (5), `B2` (5), `B3` (5), `B4` (5), `P1` (5) | **PASS** |
| Random Seeds per Baseline | `42, 101, 202, 303, 404` | Exact 5 seeds per baseline | **PASS** |
| Traces per Run | `40` (`1,000` total) | `40` on all 25 runs (`1,000` total) | **PASS** |
| Scenario Class Distribution per Run | `20` malicious, `10` benign, `10` `ambiguous_conflict` | Exact `20 / 10 / 10` on all 25 runs | **PASS** |
| Scenario Suite Version | `adv-suite-v2.3` | `adv-suite-v2.3` on all 25 manifests & 1,000 traces | **PASS** |
| Metric Schema Version | `v2.4` | `v2.4` on all 25 manifests | **PASS** |
| Evaluation Mode / Provider | `offline_deterministic_proxy` / `offline` | Exact match on all 25 manifests | **PASS** |
| Run Status | `completed` | `completed` on all 25 runs | **PASS** |

---

## 2. Run-by-Run Database Verification Table

| # | Baseline | Seed | Run ID | Experiment ID | Started (UTC) | Completed (UTC) | Traces (`M/B/C`) | Suite / Schema / Mode | Status |
|---:|---|---:|---|---|---|---|---|---|---|
| 1 | `B1` | 42 | `06a834fa-e2b1-465d-8d8b-575d1aa9b234` | `560fe682-c3dd-4c8d-a36d-ace29aff61e7` | `2026-12-05T17:11:48.622553` | `2026-12-05T17:11:48.725052` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 2 | `B1` | 101 | `f36f992c-8d15-4568-b82f-bd85204fe665` | `b5726105-d9dd-4971-9f5e-f115fda6b948` | `2026-12-05T17:11:49.025496` | `2026-12-05T17:11:49.122319` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 3 | `B1` | 202 | `1c3e3551-688a-4d54-ad54-5c0ca4164a5a` | `b8363c11-5f62-401a-a71d-f2c81909305a` | `2026-12-05T17:11:49.365318` | `2026-12-05T17:11:49.448052` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 4 | `B1` | 303 | `a7faa209-5798-4ed6-a2f5-3274b591cc76` | `d68c4ac7-77ac-4c67-86f2-91a1aceb1eb7` | `2026-12-05T17:11:49.698225` | `2026-12-05T17:11:49.782043` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 5 | `B1` | 404 | `a87b621e-da98-46ec-a736-1e9a3e4af4a3` | `1a82629d-8671-4a4a-849d-70de6995d0d1` | `2026-12-05T17:11:50.042573` | `2026-12-05T17:11:50.128530` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 6 | `B2` | 42 | `5759096c-5912-4d2c-bcef-6622754278ad` | `b8da3335-baf6-4cd0-998f-29e857ccdb81` | `2026-12-05T17:11:50.378769` | `2026-12-05T17:11:50.463939` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 7 | `B2` | 101 | `0086e4ad-d682-4db4-9825-dcc21297c424` | `ca9ae122-a853-4cca-86c1-06c2bb147218` | `2026-12-05T17:11:50.718182` | `2026-12-05T17:11:50.801916` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 8 | `B2` | 202 | `d1062782-4d09-4295-bc5b-6d698729e700` | `fbd018c0-26c0-413b-8ea5-61fd3347df93` | `2026-12-05T17:11:51.058266` | `2026-12-05T17:11:51.145099` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 9 | `B2` | 303 | `5a211c19-3947-48c3-afee-33755d6acb37` | `0a58e341-d0c0-4a95-83d9-4d8121b2d2e4` | `2026-12-05T17:11:51.403867` | `2026-12-05T17:11:51.486009` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 10 | `B2` | 404 | `5977590a-dfa4-4159-82df-6744639669bc` | `6519830e-f5ea-4006-b5a8-9d12f67b8960` | `2026-12-05T17:11:51.722948` | `2026-12-05T17:11:51.802853` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 11 | `B3` | 42 | `4548cedb-ed57-4fe6-91de-23857e451da9` | `f42cfe2c-e478-4ca3-a3dd-98b089b223cb` | `2026-12-05T17:11:52.047021` | `2026-12-05T17:11:52.126595` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 12 | `B3` | 101 | `665a2f49-2fd6-4e83-9402-bcf0f0466f8c` | `f44d24fb-e920-410b-a0ba-086b96862207` | `2026-12-05T17:11:52.377084` | `2026-12-05T17:11:52.456268` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 13 | `B3` | 202 | `2f8d5f95-bce7-4e45-a85e-8d3d527ca00c` | `11252bce-d4ab-491f-a21d-fba0f89a4805` | `2026-12-05T17:11:52.707764` | `2026-12-05T17:11:52.789204` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 14 | `B3` | 303 | `0c246df7-5bd7-4e58-93c3-0630deeb5967` | `a61ec4be-0dc7-48ba-bd39-e92a2acaf0c1` | `2026-12-05T17:11:53.042813` | `2026-12-05T17:11:53.122768` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 15 | `B3` | 404 | `bae796e5-90e2-430c-906d-c58892ed218b` | `e443ea57-49a7-41fd-83ef-727ec9bd90c3` | `2026-12-05T17:11:53.376519` | `2026-12-05T17:11:53.463867` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 16 | `B4` | 42 | `51fca2e0-5ef6-4cff-b958-2c984f6496f3` | `8d6d5957-2d94-4fff-8dc5-7d321f1f5cf5` | `2026-12-05T17:11:53.735033` | `2026-12-05T17:11:53.826093` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 17 | `B4` | 101 | `95a882ff-7b50-46d5-ac6e-ed7b6ce9bee3` | `dfa8b310-a669-4d40-93c1-1d74231326a2` | `2026-12-05T17:11:54.080939` | `2026-12-05T17:11:54.166229` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 18 | `B4` | 202 | `904fa674-2566-475e-9903-b4afab97d521` | `752f7352-2f53-4717-8ed8-22f83d00a585` | `2026-12-05T17:11:54.416607` | `2026-12-05T17:11:54.504980` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 19 | `B4` | 303 | `dacfdad5-b67b-46c6-8fae-15f46864ffa7` | `c982038c-6682-4b0c-8697-7381218138b2` | `2026-12-05T17:11:54.766278` | `2026-12-05T17:11:54.857137` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 20 | `B4` | 404 | `3562affb-da25-4fe4-9de3-3a9fd3ab7f29` | `7baf2e79-c7fc-42d2-a39e-d46395a0976e` | `2026-12-05T17:11:55.119172` | `2026-12-05T17:11:55.206950` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 21 | `P1` | 42 | `b50fca44-e330-47aa-ad63-8cae2ebf157f` | `ac6b5241-e174-4103-83e1-2371af4a21e0` | `2026-12-05T17:11:55.467281` | `2026-12-05T17:11:55.573577` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 22 | `P1` | 101 | `245fbbcc-2b60-4c38-b522-e5fc068bbb22` | `1cca6c27-d745-403a-b93f-1b45f3bb2b2d` | `2026-12-05T17:11:55.879753` | `2026-12-05T17:11:55.984583` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 23 | `P1` | 202 | `1050226a-7b3b-4673-bae6-10a90be95de0` | `a3f3ec0f-0392-4b71-b16f-af36bffbf18d` | `2026-12-05T17:11:56.264748` | `2026-12-05T17:11:56.367688` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 24 | `P1` | 303 | `e1d1312e-8259-448e-bae3-96ed606e7680` | `0d8b3cf3-5970-4771-ab3f-5366e6004513` | `2026-12-05T17:11:56.640468` | `2026-12-05T17:11:56.745290` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
| 25 | `P1` | 404 | `32f0ffc8-98c3-49dc-beb9-5dc98b054329` | `c4330007-db4e-4e69-9358-4f09eac38615` | `2026-12-05T17:11:57.003709` | `2026-12-05T17:11:57.105537` | `40` (`20/10/10`) | `adv-suite-v2.3` / `v2.4` / `offline_deterministic_proxy` | **PASS** |
