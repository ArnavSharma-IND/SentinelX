# ◈ SENTINELX

\<div align="center">

### A PROVENANCE-AWARE DUAL-CHANNEL AI FRAMEWORK

**Injection-Resilient Cybersecurity Log Analysis & Evidence-Grounded Threat Intelligence**





\


**Separating trusted security evidence from untrusted text to make AI-assisted cyber investigations more resilient, traceable, and verifiable.**

\</div>

---

## ◈ 01 — PROJECT OVERVIEW

SentinelX is a research-oriented cybersecurity framework designed to address prompt-injection manipulation and evidence reliability in AI-assisted threat investigations.

Its core architecture separates security telemetry into two processing channels:

| Channel       | Responsibility                                          |
| :------------ | :------------------------------------------------------ |
| **CHANNEL A** | Structured statistical telemetry and security evidence  |
| **CHANNEL B** | Untrusted free-text log payloads and injection analysis |

The framework combines provenance-aware processing, temporal correlation, evidence retrieval, deterministic claim verification, and confidence-aware abstention.

The objective is to ensure that attacker-controlled text does not silently become trusted security evidence.

---

## ◈ 02 — SYSTEM ARCHITECTURE

\<div align="center">

### THE SENTINELX DUAL-CHANNEL PIPELINE

\</div>

```mermaid
flowchart TB
    A["SECURITY EVENT INPUT"] --> B["FIELD-LEVEL PROVENANCE CLASSIFICATION"]

    B --> C["CHANNEL A: STRUCTURED TELEMETRY"]
    B --> D["CHANNEL B: UNTRUSTED TEXT"]

    C --> E["STATISTICAL ANALYSIS & ML"]
    D --> F["INJECTION ANALYSIS & RESTRICTED HANDLING"]

    E --> G["TEMPORAL & CROSS-EVENT CORRELATION"]
    F --> G

    G --> H["EVIDENCE RETRIEVAL"]
    H --> I["AI-ASSISTED INVESTIGATION"]

    I --> J["DETERMINISTIC CLAIM VERIFICATION"]
    J --> K["CONFIDENCE-AWARE ABSTENTION"]

    K --> L["VERIFIABLE SECURITY ASSESSMENT"]
```

### Architectural Principles

- **Provenance Isolation:** Distinguishing structured evidence from attacker-controlled content.
- **Controlled Information Flow:** Restricting how untrusted content influences investigation.
- **Evidence Traceability:** Linking generated claims to supporting evidence.
- **Deterministic Verification:** Checking claims against recorded evidence snapshots.
- **Confidence-Aware Decisions:** Abstaining when evidence is insufficient or conflicting.

---

## ◈ 03 — CORE RESEARCH MODULES

\<table> \<tr> \<td width="50%" valign="top">

### 01. Provenance Engine

Field-level classification of structured and untrusted security data.

\</td> \<td width="50%" valign="top">

### 02. Dual-Channel Processor

Separates statistical telemetry from free-text payload analysis.

\</td> \</tr> \<tr> \<td width="50%" valign="top">

### 03. Injection Analysis

Identifies and restricts potentially malicious instructions embedded in log content.

\</td> \<td width="50%" valign="top">

### 04. Correlation Engine

Performs temporal and cross-event security correlation.

\</td> \</tr> \<tr> \<td width="50%" valign="top">

### 05. Evidence Verification

Validates AI-generated claims against supporting evidence snapshots.

\</td> \<td width="50%" valign="top">

### 06. Confidence & Abstention

Handles conflicting, incomplete, or insufficient evidence.

\</td> \</tr> \</table>

---

## ◈ 04 — TECHNOLOGY STACK

\<div align="center">

### BACKEND ENGINEERING





\


### FRONTEND ENGINEERING





\


### DATABASE & INFRASTRUCTURE


\


\</div>

---

## ◈ 05 — RESEARCH & EVALUATION

SentinelX has undergone structured offline experimentation, adversarial evaluation, ablation studies, independent audit checks, and benchmark analysis.

### Research Evaluation Areas

- Offline deterministic prompt-injection resistance evaluation.
- Provenance and dual-channel ablation studies.
- Evidence-grounding and claim-verification analysis.
- Confidence-aware abstention evaluation.
- UNSW-NB15 benchmark evaluation.
- Duplicate-sensitivity and statistical analysis.
- Reproducibility and integrity audits.

### Important Experimental Distinction

Offline deterministic evaluations are not equivalent to live LLM-provider compliance experiments.

Live provider evaluation remains a separate experimental requirement. Results must be interpreted within their documented evaluation conditions and limitations.

For detailed metrics and experimental methodology, see [Validated Research Results](docs/RESEARCH_RESULTS.md).

---

## ◈ 06 — PROJECT STRUCTURE

```text
SentinelX/
│
├── backend/
│   ├── app/
│   ├── tests/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   ├── public/
│   └── package.json
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API_REFERENCE.md
│   ├── DATABASE.md
│   ├── SECURITY.md
│   ├── RESEARCH_RESULTS.md
│   └── DEMO_GUIDE.md
│
├── research/
├── scripts/
├── configs/
└── README.md
```

*The tree above illustrates the logical project organization; consult the repository for the current exact directory structure.*

---

## ◈ 07 — GETTING STARTED

### Prerequisites

- Python 3.13
- Node.js and npm
- Git
- Windows PowerShell (commands below)

### 1. Clone the repository

```powershell
git clone https://github.com/ArnavSharma-IND/SentinelX.git
cd SentinelX
```

### 2. Start the backend

```powershell
cd backend

.\\.venv\\Scripts\\Activate.ps1

$env:PYTHONPATH = "."

uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Backend endpoints**

| Service           | Address                                                                    |
| ----------------- | -------------------------------------------------------------------------- |
| Health Check      | [http://127.0.0.1:8000/api/v1/health](http://127.0.0.1:8000/api/v1/health) |
| API Documentation | [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)                   |

### 3. Start the frontend

Open another terminal:

```powershell
cd frontend

npm ci

npm run dev
```

### 4. Production build

```powershell
npm run build
```

The production build executes:

```text
tsc -b && vite build
```

---

## ◈ 08 — CONFIGURATION

Create your environment configuration:

```powershell
Copy-Item .env.example .env
```

Configure the required environment variables:

| Variable                       | Description                           |
| ------------------------------ | ------------------------------------- |
| `LLM_PROVIDER`                 | offline, gemini, or openai_compatible |
| `SECRET_KEY`                   | Application security secret           |
| `SENTINELX_INTEGRITY_HMAC_KEY` | Evidence integrity HMAC key           |

**Provider configuration**

- `offline`: Deterministic offline evaluation mode.
- `gemini`: Live Gemini provider integration.
- `openai_compatible`: Live OpenAI-compatible provider integration.

Live providers require valid credentials. Provider errors must be handled explicitly; the system must not silently fall back to offline evaluation.

Never commit `.env`, API keys, or private credentials.

---

## ◈ 09 — TESTING

Run the backend test suite:

```powershell
$env:PYTHONPATH = "backend"

backend\\.venv\\Scripts\\python.exe -m pytest backend\\tests\\ -v
```

Build the frontend:

```powershell
cd frontend
npm run build
```

Review test output and documented limitations before interpreting results.

---

## ◈ 10 — DOCUMENTATION

| Document                                     | Description                                 |
| -------------------------------------------- | ------------------------------------------- |
| [Architecture](docs/ARCHITECTURE.md)         | System architecture and processing pipeline |
| [API Reference](docs/API_REFERENCE.md)       | Backend API documentation                   |
| [Database & Integrity](docs/DATABASE.md)     | Database design and integrity mechanisms    |
| [Security & Threat Model](docs/SECURITY.md)  | Security assumptions and threat model       |
| [Research Results](docs/RESEARCH_RESULTS.md) | Validated experimental findings             |
| [Demonstration Guide](docs/DEMO_GUIDE.md)    | Project demonstration instructions          |

---

## ◈ 11 — RESEARCH SCOPE & LIMITATIONS

SentinelX focuses on cybersecurity log analysis and evidence-grounded threat investigation.

It is not a runtime behavioral firewall for AI agents and does not intercept MCP tool calls or enforce agent execution policies.

Cryptographic integrity mechanisms provide tamper detection within their documented trust boundaries. A local database and locally stored keys alone do not provide protection against an attacker controlling the host and all associated integrity material.

The framework's research claims should be interpreted according to the documented datasets, experimental configurations, evaluation methods, and limitations.

---

## ◈ 12 — PROJECT STATUS

| Milestone                         | Status                     |
| --------------------------------- | -------------------------- |
| Core framework implementation     | Completed                  |
| Dual-channel architecture         | Implemented                |
| Research experiments              | Completed                  |
| Ablation and benchmark evaluation | Completed                  |
| Testing and audit                 | Completed with limitations |
| Research manuscript               | Finalization pending       |
| Final Render deployment           | Planned — January 2027     |

**Current focus:** Research manuscript finalization and final deployment preparation.

---

## ◈ 13 — FUTURE DIRECTIONS

- Live LLM-provider adversarial evaluation.
- Expanded evaluation across additional datasets.
- Further investigation of isolated temporal-correlation effects.
- Production deployment and operational validation.
- Continued research on provenance-aware AI security.

---

## ◈ 14 — AUTHOR

\<div align="center">

### ARNAV SHARMA

**Computer Science & Artificial Intelligence**

Institute of Engineering and Management, Kolkata

\


**Research Project — SentinelX**

*Building more trustworthy AI-assisted cybersecurity investigations.*

\</div>

---

\<div align="center">

**SENTINELX · RESEARCH · SECURITY · EVIDENCE · TRUST**

\</div>
