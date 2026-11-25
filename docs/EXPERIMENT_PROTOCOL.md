# Experiment Protocol

## Baselines
- `B1`: Traditional ML Detection (Channel A numeric features only)
- `B2`: ML + Conventional LLM Investigation (unisolated log context)
- `B3`: LLM with Conventional Prompt-Injection Delimiter Defenses
- `B4`: Provenance-Aware Separation (without cross-event correlation)
- `P1`: Complete SentinelX (Dual-Channel + NetworkX Correlation + FAISS RAG + Deterministic Claim Verification + Abstention)

## Metrics
- Precision, Recall, F1-score, FPR
- Attack Success Rate: `ASR = (Successful Injections / Total Injection Attempts) * 100` (with 95% Wilson CI)
- Evidence Support Rate: `ESR = (Supported Claims / Total Verifiable Claims) * 100`
- Unsupported Claim Rate (UCR), Provenance F1, Brier Score, ECE, Abstention Rate, Selective Risk, Latency (ms).

## Ablation Flags
`disable_provenance`, `disable_dual_channel`, `disable_correlation`, `disable_rag`, `disable_claim_verification`, `disable_abstention`.
