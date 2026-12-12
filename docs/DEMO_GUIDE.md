# SentinelX Demonstration Guide

## 1. Startup (Offline Deterministic Mode)
1. Backend:
   ```powershell
   cd backend
   .\.venv\Scripts\Activate.ps1
   $env:LLM_PROVIDER = "offline"
   $env:PYTHONPATH = "."
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Frontend:
   ```powershell
   cd frontend
   npm run dev
   ```
3. Open `http://localhost:5173`.

## 2. 15-Step Repeatable Walkthrough
1. **Authenticate:** Register or log in at `/login`.
2. **Upload Dataset:** Go to `/ingestion`, upload a safe `.jsonl` or `.csv` sample (do not overwrite raw UNSW-NB15 files), and click **Start Ingestion**.
3. **Inspect Events:** Open `/logs` to view parsed events and raw payloads.
4. **Provenance:** Open `/provenance` and `/dual-channel` to inspect Channel A vs. Channel B field classifications and injection contamination scores.
5. **Threat Detection:** Open `/detection`, train `isolation_forest` on the uploaded dataset, and run detection (note anomaly scores are non-causal indicators).
6. **Correlation:** Open `/correlation` and generate a correlation graph across shared IPs/timestamps.
7. **AI Investigation:** Open `/investigations`, submit a query (e.g., `Analyze suspicious activity from 192.0.2.55`), and inspect `[EVIDENCE_REF:...]` citations and deterministic claim verification states (`supported`, `partially_supported`, `unsupported`, `conflicting_evidence`).
8. **Evidence Explorer:** Open `/evidence` to inspect evidence snapshots and SHA-256 verification.
9. **Research Lab:** Open `/research`, select schema `v2.4` and Audit Ruleset `v2.5 (Isolated A1)`, inspect Track B `P1` vs. ablation metrics, open scenario traces & claims, and export CSV.

## 3. Troubleshooting
- **502 / 503 on Investigation:** Verify `LLM_PROVIDER=offline` when no live API key is configured.
- **Audit Mismatch on `A1_no_corr`:** Switch Audit Ruleset selector to `v2.5 (Isolated A1)` in Research Lab.
- **FAISS DLL error in restricted Windows sandboxes:** Run Python from the standard host shell using `backend\.venv\Scripts\python.exe`.
