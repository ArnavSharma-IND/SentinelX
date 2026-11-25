# Research Methodology

## Research Questions
- **RQ1:** Does field-level provenance separation reduce successful prompt injection in security-log analysis?
- **RQ2:** Does dual-channel processing preserve threat-detection performance while improving resilience to malicious log content?
- **RQ3:** Does evidence provenance improve traceability and factual reliability of generated threat assessments?
- **RQ4:** How does the architecture perform against multi-event and temporally distributed injection attacks?

## Hypotheses (To Be Tested Empirically)
- **H1:** Provenance-aware separation reduces Attack Success Rate (ASR) compared with conventional LLM analysis (`B2`).
- **H2:** SentinelX (`P1`) maintains comparable F1/precision/recall on clean and adversarial datasets.
- **H3:** Deterministic claim verification reduces Unsupported Claim Rate (UCR) and increases Evidence Support Rate (ESR).
- **H4:** Cross-event NetworkX correlation improves detection of distributed/temporal injection compared with single-event filtering (`B4`).
