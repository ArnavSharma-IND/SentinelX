 <div align="center">

# ◈ SENTINELX

### A PROVENANCE-AWARE DUAL-CHANNEL AI FRAMEWORK

**INJECTION-RESILIENT CYBERSECURITY LOG ANALYSIS & EVIDENCE-GROUNDED THREAT INTELLIGENCE**

<br/>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=15&duration=3000&pause=1000&color=8B9DFF&center=true&vCenter=true&width=850&lines=PROVENANCE-AWARE+AI+SECURITY;DUAL-CHANNEL+THREAT+ANALYSIS;EVIDENCE-GROUNDED+INVESTIGATION;DETERMINISTIC+CLAIM+VERIFICATION;CONFIDENCE-AWARE+ABSTENTION" />

<br/>

<img src="https://img.shields.io/badge/DOMAIN-Cybersecurity-101827?style=for-the-badge&labelColor=101827&color=7657FF"/>
<img src="https://img.shields.io/badge/FRAMEWORK-Dual--Channel-101827?style=for-the-badge&labelColor=101827&color=00B8D9"/>
<img src="https://img.shields.io/badge/FOCUS-AI_Security-101827?style=for-the-badge&labelColor=101827&color=7657FF"/>
<img src="https://img.shields.io/badge/STATUS-Research_Complete-101827?style=for-the-badge&labelColor=101827&color=16A085"/>

<br/><br/>

**Separating trusted security evidence from untrusted text to make AI-assisted cyber investigations more resilient, traceable, and verifiable.**

<br/>

[Architecture](#-02--system-architecture) · [Research](#-05--research--evaluation) · [Installation](#-07--getting-started) · [Documentation](#-10--documentation)

<br/>

<img src="https://capsule-render.vercel.app/api?type=rect&height=3&color=0:00C6FF,50:7657FF,100:9B72FF"/>

</div>

---

<div align="center">

## ◈ 01 — PROJECT OVERVIEW

### INTELLIGENCE MUST BE GROUNDED IN EVIDENCE.

</div>

**SentinelX** is a research-oriented cybersecurity framework designed to address prompt-injection manipulation and evidence reliability in AI-assisted threat investigations.

Its central contribution is a provenance-aware dual-channel architecture that separates structured security telemetry from untrusted free-text content before investigation and analysis.

Rather than allowing attacker-controlled text to silently influence an AI-generated security assessment, SentinelX introduces controlled information flow, evidence retrieval, deterministic claim verification, and confidence-aware abstention.

### The Dual-Channel Concept

<table>
<tr>
<td width="50%" align="center">

### CHANNEL A

<img src="https://img.shields.io/badge/TRUSTED-STRUCTURED_DATA-00A88F?style=for-the-badge"/>

**Structured Security Telemetry**

Statistical features, structured event fields, and security evidence.

</td>
<td width="50%" align="center">

### CHANNEL B

<img src="https://img.shields.io/badge/UNTRUSTED-FREE_TEXT-DB8B36?style=for-the-badge"/>

**Untrusted Text Payloads**

Free-text log content and potentially malicious embedded instructions.

</td>
</tr>
</table>

| Research Dimension | Objective |
|:---|:---|
| Provenance Isolation | Distinguish trusted evidence from untrusted content |
| Information Flow | Restrict how untrusted text influences investigation |
| Evidence Retrieval | Ground investigations in recorded security evidence |
| Claim Verification | Verify AI-generated claims deterministically |
| Confidence Management | Abstain when evidence is insufficient or conflicting |

---

## ◈ 02 — SYSTEM ARCHITECTURE

<div align="center">

### THE SENTINELX DUAL-CHANNEL PIPELINE

*From raw security events to verifiable threat assessments.*

</div>

```mermaid
flowchart TB

    A["SECURITY EVENT INPUT"]

    B["FIELD-LEVEL PROVENANCE CLASSIFICATION"]

    C["CHANNEL A<br/>STRUCTURED TELEMETRY"]
    D["CHANNEL B<br/>UNTRUSTED TEXT"]

    E["STATISTICAL ANALYSIS & ML"]
    F["INJECTION ANALYSIS<br/>RESTRICTED HANDLING"]

    G["TEMPORAL & CROSS-EVENT CORRELATION"]

    H["EVIDENCE RETRIEVAL"]

    I["AI-ASSISTED INVESTIGATION"]

    J["DETERMINISTIC CLAIM VERIFICATION"]

    K["CONFIDENCE-AWARE ABSTENTION"]

    L["VERIFIABLE SECURITY ASSESSMENT"]

    A --> B

    B --> C
    B --> D

    C --> E
    D --> F

    E --> G
    F --> G

    G --> H
    H --> I

    I --> J
    J --> K
    K --> L
```

### Architectural Principles

| Principle | Description |
|:---|:---|
| Provenance Isolation | Classifies structured evidence and attacker-controlled content separately |
| Controlled Information Flow | Restricts the influence of untrusted information |
| Evidence Traceability | Links generated claims to supporting evidence |
| Deterministic Verification | Checks claims against recorded evidence snapshots |
| Confidence-Aware Decisions | Supports abstention under insufficient or conflicting evidence |

### Investigation Flow

1. Receive security event input.
2. Classify fields according to provenance.
3. Process structured telemetry and untrusted text separately.
4. Perform statistical, ML, and injection analysis.
5. Correlate events temporally and across sources.
6. Retrieve relevant supporting evidence.
7. Perform AI-assisted investigation.
8. Verify generated claims against evidence.
9. Produce a confidence-aware assessment.

---

## ◈ 03 — CORE RESEARCH MODULES

<div align="center">

### SIX CORE MODULES · ONE EVIDENCE-GROUNDED FRAMEWORK

</div>

<table>
<tr>
<td width="50%" valign="top">

### 01. PROVENANCE ENGINE

<img src="https://img.shields.io/badge/MODULE-01-7657FF?style=flat-square"/>

Field-level classification of structured and untrusted security data.

</td>
<td width="50%" valign="top">

### 02. DUAL-CHANNEL PROCESSOR

<img src="https://img.shields.io/badge/MODULE-02-00B8D9?style=flat-square"/>

Separates statistical telemetry from free-text payload analysis.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 03. INJECTION ANALYSIS

<img src="https://img.shields.io/badge/MODULE-03-DB8B36?style=flat-square"/>

Identifies and restricts potentially malicious instructions embedded in log content.

</td>
<td width="50%" valign="top">

### 04. CORRELATION ENGINE

<img src="https://img.shields.io/badge/MODULE-04-7657FF?style=flat-square"/>

Performs temporal and cross-event security correlation.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 05. EVIDENCE VERIFICATION

<img src="https://img.shields.io/badge/MODULE-05-00B8D9?style=flat-square"/>

Validates AI-generated claims against supporting evidence snapshots.

</td>
<td width="50%" valign="top">

### 06. CONFIDENCE & ABSTENTION

<img src="https://img.shields.io/badge/MODULE-06-DB8B36?style=flat-square"/>

Handles conflicting, incomplete, or insufficient evidence.

</td>
</tr>
</table>

---

## ◈ 04 — TECHNOLOGY STACK

<div align="center">

### BACKEND ENGINEERING

<img src="https://skillicons.dev/icons?i=python,fastapi&theme=dark"/>

### FRONTEND ENGINEERING

<img src="https://skillicons.dev/icons?i=react,typescript,vite&theme=dark"/>

### DATABASE & INFRASTRUCTURE

<img src="https://skillicons.dev/icons?i=sqlite,git,github&theme=dark"/>

</div>

### Core Development Environment

| Component | Technology |
|:---|:---|
| Backend Language | Python 3.13 |
| Backend Framework | FastAPI |
| ASGI Server | Uvicorn |
| Frontend | React |
| Frontend Language | TypeScript |
| Build Tool | Vite |
| Backend Testing | pytest |
| Version Control | Git / GitHub |

*The table identifies the technologies indicated by the project configuration and development instructions. Consult the repository for the complete dependency inventory.*

---

## ◈ 05 — RESEARCH & EVALUATION

<div align="center">

### FROM ARCHITECTURAL HYPOTHESIS TO EXPERIMENTAL EVALUATION

</div>

SentinelX has undergone structured offline experimentation, adversarial evaluation, ablation studies, independent audit checks, and benchmark analysis.

### Research Evaluation Areas

| Evaluation Area | Research Focus |
|:---|:---|
| Prompt-Injection Resistance | Offline deterministic adversarial evaluation |
| Provenance Isolation | Dual-channel ablation studies |
| Evidence Grounding | Claim-verification analysis |
| Confidence Management | Abstention evaluation |
| Benchmark Evaluation | UNSW-NB15 |
| Statistical Analysis | Duplicate sensitivity and statistical analysis |
| Reproducibility | Reproducibility and integrity audits |

### Research Evaluation Pipeline

```mermaid
flowchart LR

    A["EXPERIMENT DESIGN"]
    B["OFFLINE EVALUATION"]
    C["ABLATION STUDIES"]
    D["BENCHMARK ANALYSIS"]
    E["INDEPENDENT AUDIT"]
    F["VALIDATED FINDINGS"]

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
```

### Important Experimental Distinction

> Offline deterministic evaluations are not equivalent to live LLM-provider compliance experiments.

Live provider evaluation remains a separate experimental requirement.

Results must be interpreted within their documented evaluation conditions and limitations.

For detailed metrics, methodology, and validated findings:

**[View Validated Research Results →](docs/RESEARCH_RESULTS.md)**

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

<sub>The tree illustrates the logical project organization. Consult the repository for the current exact directory structure.</sub>

---

## ◈ 07 — GETTING STARTED

### Prerequisites

| Requirement | Version / Tool |
|:---|:---|
| Python | 3.13 |
| Node.js | Required |
| npm | Required |
| Git | Required |
| Terminal | Windows PowerShell |

### 01 — Clone the Repository

```powershell
git clone https://github.com/ArnavSharma-IND/SentinelX.git

cd SentinelX
```

### 02 — Start the Backend

```powershell
cd backend

.\.venv\Scripts\Activate.ps1

$env:PYTHONPATH = "."

uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Backend Endpoints

| Service | Local Address |
|:---|:---|
| Health Check | http://127.0.0.1:8000/api/v1/health |
| API Documentation | http://127.0.0.1:8000/docs |

### 03 — Start the Frontend

Open another PowerShell terminal:

```powershell
cd frontend

npm ci

npm run dev
```

Open the local development URL printed by Vite in the terminal.

### 04 — Production Build

```powershell
npm run build
```

The production build executes:

```text
tsc -b && vite build
```

---

## ◈ 08 — CONFIGURATION

### Environment Setup

Create your environment configuration from the example:

```powershell
Copy-Item .env.example .env
```

### Environment Variables

| Variable | Description |
|:---|:---|
| `LLM_PROVIDER` | Provider selection |
| `SECRET_KEY` | Application security secret |
| `SENTINELX_INTEGRITY_HMAC_KEY` | Evidence integrity HMAC key |

### Provider Configuration

| Provider | Mode |
|:---|:---|
| `offline` | Deterministic offline evaluation |
| `gemini` | Live Gemini provider integration |
| `openai_compatible` | Live OpenAI-compatible provider integration |

### Important Configuration Notes

- Live providers require valid credentials.
- Provider errors must be handled explicitly.
- The system must not silently fall back to offline evaluation.
- Never commit `.env`, API keys, or private credentials.

---

## ◈ 09 — TESTING

### Backend Test Suite

Run the backend tests from the repository root:

```powershell
$env:PYTHONPATH = "backend"

backend\.venv\Scripts\python.exe -m pytest backend\tests\ -v
```

### Frontend Production Build

```powershell
cd frontend

npm run build
```

The frontend build performs TypeScript compilation and Vite production bundling.

**Testing principle:** Review test output and documented limitations before interpreting results. A passing test suite does not, by itself, establish the validity of every research claim.

---

## ◈ 10 — DOCUMENTATION

<div align="center">

### TECHNICAL DOCUMENTATION & RESEARCH RECORDS

</div>

| Document | Description |
|:---|:---|
| [Architecture](docs/ARCHITECTURE.md) | System architecture and processing pipeline |
| [API Reference](docs/API_REFERENCE.md) | Backend API documentation |
| [Database & Integrity](docs/DATABASE.md) | Database design and integrity mechanisms |
| [Security & Threat Model](docs/SECURITY.md) | Security assumptions and threat model |
| [Research Results](docs/RESEARCH_RESULTS.md) | Validated experimental findings |
| [Demonstration Guide](docs/DEMO_GUIDE.md) | Project demonstration instructions |

---

## ◈ 11 — RESEARCH SCOPE & LIMITATIONS

SentinelX focuses on cybersecurity log analysis and evidence-grounded threat investigation.

### What SentinelX Addresses

- Provenance-aware security event processing.
- Separation of structured telemetry and untrusted text.
- Prompt-injection analysis within log content.
- Evidence retrieval and claim verification.
- Confidence-aware security assessments.

### What SentinelX Does Not Claim

- It is not a runtime behavioral firewall for AI agents.
- It does not intercept MCP tool calls.
- It does not enforce agent execution policies.
- It does not provide unconditional protection against an attacker controlling the host and its integrity material.

### Cryptographic Integrity Boundaries

Cryptographic integrity mechanisms provide tamper detection within their documented trust boundaries.

A local database and locally stored keys alone do not provide protection against an attacker controlling the host and all associated integrity material.

Research claims should be interpreted according to the documented datasets, experimental configurations, evaluation methods, and limitations.

---

## ◈ 12 — PROJECT STATUS

<div align="center">

### RESEARCH & DEVELOPMENT MILESTONES

</div>

| Milestone | Status |
|:---|:---|
| Core Framework Implementation | Completed |
| Dual-Channel Architecture | Implemented |
| Research Experiments | Completed |
| Ablation & Benchmark Evaluation | Completed |
| Testing & Audit | Completed with limitations |
| Research Manuscript | Finalization pending |
| Final Render Deployment | Planned — January 2027 |

### Current Focus

**Research manuscript finalization and final deployment preparation.**

---

## ◈ 13 — FUTURE DIRECTIONS

SentinelX provides a foundation for further investigation into provenance-aware AI security.

### Planned Research Extensions

**01 — Live LLM-Provider Adversarial Evaluation**

Extend evaluation beyond offline deterministic testing to investigate provider behavior under documented experimental conditions.

**02 — Expanded Dataset Evaluation**

Investigate generalization across additional cybersecurity datasets.

**03 — Temporal-Correlation Analysis**

Further isolate and investigate the effects of temporal correlation.

**04 — Production Deployment**

Prepare deployment and operational validation.

**05 — Provenance-Aware AI Security**

Continue research into trustworthy AI-assisted cybersecurity investigations.

---

## ◈ 14 — AUTHOR

<div align="center">

### ARNAV SHARMA

**Computer Science & Artificial Intelligence**

Institute of Engineering and Management, Kolkata

<br/>

<a href="https://github.com/ArnavSharma-IND">
<img src="https://img.shields.io/badge/GitHub-ArnavSharma--IND-181717?style=for-the-badge&logo=github"/>
</a>

<a href="https://www.linkedin.com/in/arnav-sharma-dev/">
<img src="https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin"/>
</a>

<br/><br/>

**RESEARCH PROJECT — SENTINELX**

*Building more trustworthy AI-assisted cybersecurity investigations.*

<br/><br/>

<img src="https://capsule-render.vercel.app/api?type=waving&height=130&color=0:101827,45:343A9A,100:7657FF&section=footer"/>

**SENTINELX · RESEARCH · SECURITY · EVIDENCE · TRUST**

</div>
