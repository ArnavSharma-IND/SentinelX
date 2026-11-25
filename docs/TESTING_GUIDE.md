# Testing Guide

## Backend Automated Suite
```bash
backend/.venv/Scripts/pytest backend/tests/test_sentinelx_e2e.py -v
```
Covers health check, registration/RBAC enforcement, JSONL upload & ingestion (including malformed record preservation), provenance classification, dual-channel isolation, ML training & inference, NetworkX correlation, 14-scenario adversarial evaluation (`B2` vs `P1`), FAISS RAG + offline LLM investigation + deterministic claim verification, experiment execution & CSV export, overview stats, and hash-chained audit logs.

## Frontend Build Check
```bash
npm --prefix frontend run build
```
