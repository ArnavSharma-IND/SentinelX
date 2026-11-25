# Dual-Channel Design

See [DATA_PROVENANCE.md](DATA_PROVENANCE.md) and `backend/app/dual_channel/processor.py`.
- **Channel A:** Extracts 11 numeric/categorical/temporal features strictly from provenance-validated structured fields.
- **Channel B:** Isolates untrusted text, applies 7 deterministic regex-based injection pattern families, computes `contamination_score`, and strips control characters / angle-bracket delimiters.
