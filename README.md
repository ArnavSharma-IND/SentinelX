# SentinelX

**Full Research Title:**  
*SentinelX: A Provenance-Aware Dual-Channel AI Framework for Injection-Resilient Cybersecurity Log Analysis and Evidence-Grounded Threat Intelligence.*

**Author:** Arnav Sharma  
**Department:** Computer Science and Engineering (Artificial Intelligence)  
**Institution:** Institute of Engineering & Management, Kolkata  
**Project Mentor:** Prof. Anjan Kumar Payra  

---

## Overview

SentinelX is a provenance-constrained cybersecurity log analysis and evidence-grounded AI investigation framework. It separates structured security evidence (**Channel A**) from potentially attacker-controlled textual content (**Channel B**), enforces explicit controlled information flow between channels, performs ML anomaly detection and temporal cross-event correlation, conducts adversarial prompt-injection evaluation, and verifies LLM-generated threat assessment claims deterministically against original security records.

> **Research Boundary:** SentinelX analyzes security evidence (logs, network flows, and event records). It is **not** a runtime behavioral firewall for MCP-based AI agents and does not perform tool-call interception or agent execution enforcement.

## Architecture Highlights

1. **Field-Level Data Provenance:** Classifies every parsed field (`collector_generated`, `system_generated`, `application_generated`, `externally_controlled`, `derived`, `unknown`) and enforces configurable provenance policies.
2. **Dual-Channel Processing:**
   - **Channel A (Structured Evidence):** Validated IPs, ports, protocols, timestamps, counts, flow metadata -> statistical & ML anomaly detection (Isolation Forest, Random Forest, One-Class SVM, Autoencoder).
   - **Channel B (Untrusted Text):** User-agents, URLs, HTTP headers, application messages -> injection pattern analysis, context contamination checks, and safe evidence-linked representation.
3. **Controlled Information Flow:** Explicit policy-enforced boundary governing what crosses from Channel B to LLM investigation context, with deterministic application-side enforcement.
4. **Temporal & Cross-Event Correlation:** NetworkX-based graph correlation across time windows, source/destination IPs, sessions, and users.
5. **Evidence-Grounded LLM Investigation & Claim Verification:** FAISS-backed retrieval with provenance metadata filtering, provider-agnostic LLM interface (Gemini / OpenAI-compatible / documented Offline Mode), deterministic claim-level verification (`supported`, `partially_supported`, `conflicting_evidence`, `unsupported`, `insufficient_evidence`), and confidence-aware abstention.
6. **Research Experimentation Framework:** Reproducible baselines (`B1`–`B4`, `P1`), ablation toggles, dataset adapters (CICIDS2017, UNSW-NB15, LogHub, HDFS, LogInject-1.0, AIT-LDS, user-supplied), and formal metrics (Precision, Recall, F1, FPR, ASR, ESR, UCR, Brier, ECE, Abstention Rate, Selective Risk).

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
docker compose exec backend alembic upgrade head
```

See [docs/DOCKER_DEPLOYMENT.md](docs/DOCKER_DEPLOYMENT.md) for full deployment, backup, and restore instructions.

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Research Methodology](docs/RESEARCH_METHODOLOGY.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Data Provenance](docs/DATA_PROVENANCE.md)
- [Dual-Channel Design](docs/DUAL_CHANNEL_DESIGN.md)
- [ML Pipeline](docs/ML_PIPELINE.md)
- [LLM Security](docs/LLM_SECURITY.md)
- [Experiment Protocol](docs/EXPERIMENT_PROTOCOL.md)
- [Dataset Guide](docs/DATASET_GUIDE.md)
- [API Documentation](docs/API_DOCUMENTATION.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [Docker Deployment](docs/DOCKER_DEPLOYMENT.md)
- [Security Hardening](docs/SECURITY_HARDENING.md)
- [Testing Guide](docs/TESTING_GUIDE.md)
- [Reproducibility](docs/REPRODUCIBILITY.md)
- [Limitations](docs/LIMITATIONS.md)
