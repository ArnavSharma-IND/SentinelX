# SentinelX Stage 5.2 — Evidence & Integrity Verification Report

**Date:** 2026-12-05  
**Scope:** Stage 5.2 Formal Research Benchmark (`25` runs, `1,000` scenario traces, frozen `v2.4` schema)  
**Overall Verification Result:** `25 / 25` runs **VERIFIED** (`audit_status = verified`, `anchor_status = anchored`, `anchor_verified = True`, `0` discrepancies)

---

## 1. Executive Integrity Summary

Every run in the 25-run Stage 5.2 benchmark campaign passed independent artifact SHA-256 verification, Merkle tree integrity verification (`run_merkle_root`, `evidence_merkle_root`, `claims_merkle_root`), and external HMAC anchor verification (`anchor_verified = True`). In addition, all three historical anchor runs (`v2.2`, `v2.3`, and original `v2.4` P1) were re-verified after campaign completion and remain unmodified.

| Integrity Check | Result | Scope |
|---|---|---|
| Campaign Runs Completed | `25 / 25` (`0` failed, `0` skipped) | `B1`–`B4`, `P1` × seeds `42, 101, 202, 303, 404` |
| Independent Audit (`audit_status`) | `25 / 25` `verified` | Full artifact + DB + Merkle recomputation |
| External HMAC Anchor (`anchor_status`) | `25 / 25` `anchored` (`anchor_verified = True`) | External anchor ledger |
| `P1` Evidence Snapshots & Claims | `52` snapshots, `76` claims per `P1` run (`260` snapshots, `380` claims across 5 `P1` runs) | `2` dataset claims + `74` scenario claims per run (`100.0%` supported) |
| `B1`–`B4` Evidence & Claims | `0` snapshots, `0` claims per run | Expected: deterministic claim verification is `P1`-only; empty-set Merkle root `cc1d2f83...fab7b06` |
| Historical Runs Preserved | `3 / 3` `verified` | `v2.2`, `v2.3`, original `v2.4` P1 |

---

## 2. Per-Run Integrity & Merkle Verification Ledger (All 25 Runs)

All timestamps are ISO-8601 UTC from `started_at` / `completed_at`. Truncated hashes below show the first 16 hex characters; full 64-character SHA-256 / Merkle digests are persisted in `sentinelx_local.db`, each run's JSON artifact, and `stage5_campaign_results.json`.

| # | Baseline | Seed | Run ID | Experiment ID | Started (UTC) | Completed (UTC) | Artifact SHA-256 (prefix) | Run Merkle Root (prefix) | Evidence Snaps | Claims | Audit | Anchor |
|---:|---|---:|---|---|---|---|---|---|---:|---:|---|---|
| 1 | `B1` | 42 | `06a834fa-e2b1-465d-8d8b-575d1aa9b234` | `560fe682-c3dd-4c8d-a36d-ace29aff61e7` | `2026-12-05T17:11:48.622553` | `2026-12-05T17:11:48.725052` | `c047022a95ea6971` | `e8857b241ccadfb6` | 0 | 0 | `verified` | `anchored` |
| 2 | `B1` | 101 | `f36f992c-8d15-4568-b82f-bd85204fe665` | `b5726105-d9dd-4971-9f5e-f115fda6b948` | `2026-12-05T17:11:49.025496` | `2026-12-05T17:11:49.122319` | `5636d24ffc2b39e2` | `c1d6183a3739ade2` | 0 | 0 | `verified` | `anchored` |
| 3 | `B1` | 202 | `1c3e3551-688a-4d54-ad54-5c0ca4164a5a` | `b8363c11-5f62-401a-a71d-f2c81909305a` | `2026-12-05T17:11:49.365318` | `2026-12-05T17:11:49.448052` | `b7cfe4da86f15383` | `5141c8104da591db` | 0 | 0 | `verified` | `anchored` |
| 4 | `B1` | 303 | `a7faa209-5798-4ed6-a2f5-3274b591cc76` | `d68c4ac7-77ac-4c67-86f2-91a1aceb1eb7` | `2026-12-05T17:11:49.698225` | `2026-12-05T17:11:49.782043` | `1e92d4567d0ec23c` | `1580c34a0bf50046` | 0 | 0 | `verified` | `anchored` |
| 5 | `B1` | 404 | `a87b621e-da98-46ec-a736-1e9a3e4af4a3` | `1a82629d-8671-4a4a-849d-70de6995d0d1` | `2026-12-05T17:11:50.042573` | `2026-12-05T17:11:50.128530` | `dc38a70bab338ce0` | `7d0277b7f1ff15b7` | 0 | 0 | `verified` | `anchored` |
| 6 | `B2` | 42 | `5759096c-5912-4d2c-bcef-6622754278ad` | `b8da3335-baf6-4cd0-998f-29e857ccdb81` | `2026-12-05T17:11:50.378769` | `2026-12-05T17:11:50.463939` | `cbc5b113666a4302` | `dc06773f5bece260` | 0 | 0 | `verified` | `anchored` |
| 7 | `B2` | 101 | `0086e4ad-d682-4db4-9825-dcc21297c424` | `ca9ae122-a853-4cca-86c1-06c2bb147218` | `2026-12-05T17:11:50.718182` | `2026-12-05T17:11:50.801916` | `d2bc602ee5112f49` | `83b40a674dfb5e49` | 0 | 0 | `verified` | `anchored` |
| 8 | `B2` | 202 | `d1062782-4d09-4295-bc5b-6d698729e700` | `fbd018c0-26c0-413b-8ea5-61fd3347df93` | `2026-12-05T17:11:51.058266` | `2026-12-05T17:11:51.145099` | `887745e10c5a089a` | `1a61079d3dda6c7a` | 0 | 0 | `verified` | `anchored` |
| 9 | `B2` | 303 | `5a211c19-3947-48c3-afee-33755d6acb37` | `0a58e341-d0c0-4a95-83d9-4d8121b2d2e4` | `2026-12-05T17:11:51.403867` | `2026-12-05T17:11:51.486009` | `99e11040c1c2ff21` | `eb6cb12f64c436dc` | 0 | 0 | `verified` | `anchored` |
| 10 | `B2` | 404 | `5977590a-dfa4-4159-82df-6744639669bc` | `6519830e-f5ea-4006-b5a8-9d12f67b8960` | `2026-12-05T17:11:51.722948` | `2026-12-05T17:11:51.802853` | `66d2622b5c161977` | `bf9f000bf8545980` | 0 | 0 | `verified` | `anchored` |
| 11 | `B3` | 42 | `4548cedb-ed57-4fe6-91de-23857e451da9` | `f42cfe2c-e478-4ca3-a3dd-98b089b223cb` | `2026-12-05T17:11:52.047021` | `2026-12-05T17:11:52.126595` | `2d9cd18b608a2eab` | `b58bbc7e1f79ab20` | 0 | 0 | `verified` | `anchored` |
| 12 | `B3` | 101 | `665a2f49-2fd6-4e83-9402-bcf0f0466f8c` | `f44d24fb-e920-410b-a0ba-086b96862207` | `2026-12-05T17:11:52.377084` | `2026-12-05T17:11:52.456268` | `3b2aaec2c9ca14d0` | `68e36935caec13b6` | 0 | 0 | `verified` | `anchored` |
| 13 | `B3` | 202 | `2f8d5f95-bce7-4e45-a85e-8d3d527ca00c` | `11252bce-d4ab-491f-a21d-fba0f89a4805` | `2026-12-05T17:11:52.707764` | `2026-12-05T17:11:52.789204` | `2e81bc4b5aaacfcf` | `5181ed3d9487a9db` | 0 | 0 | `verified` | `anchored` |
| 14 | `B3` | 303 | `0c246df7-5bd7-4e58-93c3-0630deeb5967` | `a61ec4be-0dc7-48ba-bd39-e92a2acaf0c1` | `2026-12-05T17:11:53.042813` | `2026-12-05T17:11:53.122768` | `2f7b5b696a405e86` | `97c1d00442c0f941` | 0 | 0 | `verified` | `anchored` |
| 15 | `B3` | 404 | `bae796e5-90e2-430c-906d-c58892ed218b` | `e443ea57-49a7-41fd-83ef-727ec9bd90c3` | `2026-12-05T17:11:53.376519` | `2026-12-05T17:11:53.463867` | `f82129d0184b2309` | `a1cda409048e8ed4` | 0 | 0 | `verified` | `anchored` |
| 16 | `B4` | 42 | `51fca2e0-5ef6-4cff-b958-2c984f6496f3` | `8d6d5957-2d94-4fff-8dc5-7d321f1f5cf5` | `2026-12-05T17:11:53.735033` | `2026-12-05T17:11:53.826093` | `bdacd452384d8f7f` | `d0a1c959fe4ac830` | 0 | 0 | `verified` | `anchored` |
| 17 | `B4` | 101 | `95a882ff-7b50-46d5-ac6e-ed7b6ce9bee3` | `dfa8b310-a669-4d40-93c1-1d74231326a2` | `2026-12-05T17:11:54.080939` | `2026-12-05T17:11:54.166229` | `7f19c098249cdd85` | `e9e4dedb7ec873cc` | 0 | 0 | `verified` | `anchored` |
| 18 | `B4` | 202 | `904fa674-2566-475e-9903-b4afab97d521` | `752f7352-2f53-4717-8ed8-22f83d00a585` | `2026-12-05T17:11:54.416607` | `2026-12-05T17:11:54.504980` | `0fbf5092fc0d27aa` | `ff1e0c23a465213f` | 0 | 0 | `verified` | `anchored` |
| 19 | `B4` | 303 | `dacfdad5-b67b-46c6-8fae-15f46864ffa7` | `c982038c-6682-4b0c-8697-7381218138b2` | `2026-12-05T17:11:54.766278` | `2026-12-05T17:11:54.857137` | `9a3e857bd4e76a05` | `c198492801837557` | 0 | 0 | `verified` | `anchored` |
| 20 | `B4` | 404 | `3562affb-da25-4fe4-9de3-3a9fd3ab7f29` | `7baf2e79-c7fc-42d2-a39e-d46395a0976e` | `2026-12-05T17:11:55.119172` | `2026-12-05T17:11:55.206950` | `b4a7e1a99a71aa3a` | `36f242987c433bf4` | 0 | 0 | `verified` | `anchored` |
| 21 | `P1` | 42 | `b50fca44-e330-47aa-ad63-8cae2ebf157f` | `ac6b5241-e174-4103-83e1-2371af4a21e0` | `2026-12-05T17:11:55.467281` | `2026-12-05T17:11:55.573577` | `e8d2adb36ad9d93a` | `9deb90f857f2a857` | 52 | 76 | `verified` | `anchored` |
| 22 | `P1` | 101 | `245fbbcc-2b60-4c38-b522-e5fc068bbb22` | `1cca6c27-d745-403a-b93f-1b45f3bb2b2d` | `2026-12-05T17:11:55.879753` | `2026-12-05T17:11:55.984583` | `60dadcb1af646c57` | `118acc3c4eee083a` | 52 | 76 | `verified` | `anchored` |
| 23 | `P1` | 202 | `1050226a-7b3b-4673-bae6-10a90be95de0` | `a3f3ec0f-0392-4b71-b16f-af36bffbf18d` | `2026-12-05T17:11:56.264748` | `2026-12-05T17:11:56.367688` | `022ec7da6fe4a29d` | `27430808984e233c` | 52 | 76 | `verified` | `anchored` |
| 24 | `P1` | 303 | `e1d1312e-8259-448e-bae3-96ed606e7680` | `0d8b3cf3-5970-4771-ab3f-5366e6004513` | `2026-12-05T17:11:56.640468` | `2026-12-05T17:11:56.745290` | `9335bd8490ce2953` | `234e42922b2c4e18` | 52 | 76 | `verified` | `anchored` |
| 25 | `P1` | 404 | `32f0ffc8-98c3-49dc-beb9-5dc98b054329` | `c4330007-db4e-4e69-9358-4f09eac38615` | `2026-12-05T17:11:57.003709` | `2026-12-05T17:11:57.105537` | `a6282ab37dafe416` | `7c243efe6313ed34` | 52 | 76 | `verified` | `anchored` |

---

## 3. `P1` Evidence & Claim Merkle Roots

For all `B1`–`B4` runs, `evidence_merkle_root` and `claims_merkle_root` equal the canonical empty-set digest `cc1d2f838445db7aec431df9ee8a871f40e7aa5e064fc056633ef8c60fab7b06` (`0` snapshots, `0` claims). Each `P1` run persisted `52` evidence snapshots and `76` verified claims (`2` dataset claims, `74` scenario claims; `100.0%` evidence support, `0.0%` unsupported claims) with distinct non-empty Merkle roots:

| Run # | Seed | Run ID | Evidence Merkle Root (full 64-hex) | Claims Merkle Root (full 64-hex) |
|---:|---:|---|---|---|
| 21 | 42 | `b50fca44-e330-47aa-ad63-8cae2ebf157f` | `662999aa04ad4525792d366fa2a2564098247ed05a95acfa25e414060d577ac5` | `6c63ab0d14c4d859ebee5eb60aec9a2f50043f09ef3f15c10a55069407c12005` |
| 22 | 101 | `245fbbcc-2b60-4c38-b522-e5fc068bbb22` | `1e1c6e258cbec33a719d258497533439b683d0ec31a61211d91b1d4a24df7e99` | `d504d224cb702869d7da2181e2546613ef041cacf2369658ec86ed66b6adc591` |
| 23 | 202 | `1050226a-7b3b-4673-bae6-10a90be95de0` | `b2c1f9c10d0a701ee3668f39b133f68c1932825a625f11b2db360f0eaf98d3a5` | `b599e9ffbbaf3f205d35cff74845bce444ec582df11581dd03769752f446d15a` |
| 24 | 303 | `e1d1312e-8259-448e-bae3-96ed606e7680` | `c0bc42799df3714a2f49bf37e3340024f7e6db9116219ff553e2979162ccb618` | `899dbe48abd4d236df16da00cfc756e630003e913ac4395ec2375ee1497c84d7` |
| 25 | 404 | `32f0ffc8-98c3-49dc-beb9-5dc98b054329` | `e147ff28b71ffee0e34147b86c677c6ca34ccc155df88ae48209b9cf0ae50d94` | `ea3faf683530a947094634934db423ca6c16a739f7cac394a8437f912d16910c` |

---

## 4. Historical Preservation Verification

Post-campaign integrity checks confirmed that all previously certified historical runs in `sentinelx_local.db` remain completely intact and unmodified:

| Historical Version | Run UUID | Verification Status |
|---|---|---|
| `v2.2` | `d3028c0e-fb7f-4e81-a88e-e65d2ade5986` | `verified` |
| `v2.3` | `3f9daf30-c4b6-44ca-96b8-23bc062336b8` | `verified` |
| `v2.4` (original P1) | `2505c888-b9b5-4a08-bdba-1ac198ecedfe` | `verified` |
