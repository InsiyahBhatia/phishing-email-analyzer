# PhishScope AI

An AI-powered phishing email analysis platform with a SOC-grade React frontend, n8n workflow backend, FastAPI email parser, and PostgreSQL database.

Upload a `.eml` file and get instant threat intelligence enrichment, AI-generated verdicts, MITRE ATT&CK mapping, IOC extraction, and investigation reports.

---

## Screenshots

| Dashboard | Investigation Details |
|-----------|----------------------|
| ![Dashboard](screenshots/dashboard-overview.png) | ![Details](screenshots/investigation-details.png) |

| Workflow Canvas | Slack Alert |
|----------------|-------------|
| ![Workflow](screenshots/workflow-canvas.png) | ![Slack](screenshots/slack-alert.png) |

---

## Architecture

```mermaid
flowchart TD
    A["React Frontend<br/><i>port 5173</i>"] -->|POST /webhook/phishing-analysis| B["n8n Webhook<br/><i>port 5679</i>"]
    B -->|multipart/form-data| C["FastAPI Email Parser<br/><i>port 8000</i>"]
    C -->|parsed email JSON| D["Extract IOCs"]
    D --> E["VirusTotal"]
    E --> F["VT Transform"]
    F --> G["AbuseIPDB"]
    G --> H["AlienVault OTX"]
    H --> I["OTX Transform"]
    I --> J["WHOIS / RDAP"]
    J --> K["Condense Enrichment"]
    K --> L["AI Agent<br/><i>Groq llama-3.3-70b</i>"]
    L -->|"structured JSON"| M["Risk Score"]
    M --> N["Threat Intel Summary"]
    N --> O["Save to Postgres"]
    N --> P{"Risk >= 70?"}
    O --> Q["Prepare Response"]
    Q --> R["Respond to Webhook"]
    P -->|Yes| S["Slack Alert"]
    P -->|No| T["Done"]

    style A fill:#0B1120,stroke:#3b82f6,color:#fff
    style B fill:#0B1120,stroke:#f59e0b,color:#fff
    style C fill:#0B1120,stroke:#10b981,color:#fff
    style L fill:#0B1120,stroke:#a855f7,color:#fff
    style O fill:#0B1120,stroke:#06b6d4,color:#fff
    style S fill:#0B1120,stroke:#ef4444,color:#fff
```

---

## Architecture & System Design

![PhishScope AI End-to-End Circular SOC Architecture](screenshots/system-architecture-v4.png)

### 3-Tier SOC Workflow Explanation
PhishScope AI utilizes a decoupled, resilient 3-tier architecture for processing email threat intelligence:

1. **Presentation Tier (Vite + React 19 SOC Console)**:
   - Provides a real-time Security Operations Center (SOC) dashboard.
   - Allows security analysts to upload raw `.eml` files and inspect threat histories, IOC extraction summaries, MITRE ATT&CK mappings, and risk metrics.
2. **Workflow Orchestration Tier (n8n Engine)**:
   - Serves as the central orchestration pipeline.
   - Ingests raw email payloads via Webhooks, coordinates parsing, triggers multi-feed Threat Intelligence queries, sends context prompts to LLM AI agents, and routes incidents based on calculated risk scores.
3. **Component & Services Tier (FastAPI, Threat Hub, Groq LLM, PostgreSQL & Alerting)**:
   - **FastAPI Email Parser**: Decodes raw MIME body text, headers, and attachments into clean JSON.
   - **Threat Intel Hub**: Queries VirusTotal, AbuseIPDB, AlienVault OTX, and WHOIS/RDAP in parallel to extract real-time reputation scores.
   - **Groq LLM Service (`llama-3.3-70b-versatile`)**: Synthesizes threat signals and returns structured AI reasoning and risk scoring.
   - **Persistence & Dispatch**: Stores complete analysis reports in PostgreSQL database and routes high-risk alerts (`Risk Score >= 70`) directly to Slack `#phishing-alerts`.

---

## Evaluation & Benchmark Performance

![PhishScope AI Detection Verification & Accuracy Analysis](screenshots/performance-metrics.png)

### Performance Charts & Quantitative Audit Explanation
To rigorously measure detection accuracy, PhishScope AI was benchmarked across three separate evaluation sets using an automated evaluation harness:

* **Offline Heuristic Baseline (592 samples)**: Evaluated standard static rule engine heuristics. Achieved high **Precision (96.5%)**, but struggled with obfuscated/novel phishing threats (**Recall / Catch Rate: 47.9%**, **F1-Score: 0.641**, **Accuracy: 73.5%**).
* **Production n8n AI Pipeline (38 validation samples)**: Fully enriched live AI pipeline using Groq `llama-3.3-70b`. Achieved **100.0% Precision**, **100.0% Recall (Catch Rate)**, **1.000 F1-Score**, and **100.0% Accuracy** (25 Phishing correctly flagged, 13 Legitimate correctly cleared, 0 False Positives/Negatives).
* **Full Database Audit (171 live records)**: Comprehensive audit over live historical SOC database records. Demonstrated sustained real-world efficacy with **98.2% Precision**, **93.1% Recall**, **95.5% F1-Score**, and **94.2% Accuracy** (108 Phishing caught, 53 Legitimate cleared, 2 False Positives, 8 False Negatives).

---

**Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, React Router, Axios, Recharts, Lucide Icons

**Backend:** FastAPI (Python), n8n (Docker), PostgreSQL (Docker), Groq API (llama-3.3-70b-versatile)

**Enrichment:** VirusTotal, AlienVault OTX, AbuseIPDB, WHOIS/RDAP

---

## Getting Started

### Prerequisites

- Node.js 18+
- Python 3.10+
- Docker (for n8n and PostgreSQL)
- Groq API key (for AI analysis)

### 1. Start PostgreSQL (Docker)

```bash
docker run -d --name n8n-postgres \
  --network n8n_default \
  -e POSTGRES_DB=phishing_analysis \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres123 \
  -p 5432:5432 \
  postgres:15
```

### 2. Start n8n (Docker)

```bash
docker run -d --name n8n \
  --network n8n_default \
  -p 5679:5678 \
  -e N8N_ENCRYPTION_KEY=phishscope123secretkey \
  -e DB_TYPE=postgresdb \
  -e DB_POSTGRESDB_HOST=n8n-postgres \
  -e DB_POSTGRESDB_DATABASE=phishing_analysis \
  -e DB_POSTGRESDB_USER=postgres \
  -e DB_POSTGRESDB_PASSWORD=postgres123 \
  n8nio/n8n
```

### 3. Import the n8n Workflow

1. Open n8n at `http://localhost:5679`
2. Import `workflows/AI Phishing Email Analysis & Incident Response Platform .json`
3. Configure credentials: VirusTotal, AbuseIPDB, AlienVault OTX, Groq API, Slack (optional)

### 4. Start FastAPI Parser

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### 5. Start React Frontend

```bash
npm install
npm run dev
```

Open http://localhost:5173

---

## Evaluation & Benchmark Harness

PhishScope includes an evaluation framework for testing detection accuracy, precision, recall, and F1-score across raw baseline heuristics vs. live n8n AI workflows.

### Run Benchmark Evaluation

```bash
cd backend

# 1. Offline Scorer Baseline (Fast, 592 samples)
python evaluation/evaluate.py --mode import --manifest evaluation/data/rawtest/manifest.json --out-report evaluation/results/raw_report.md

# 2. Live n8n Pipeline Evaluation (50 samples)
python evaluation/evaluate.py --mode n8n --manifest evaluation/data/n8n_50set/manifest.json --delay 65 --out-report evaluation/results/n8n_50set_report.md
```

### Key Performance Summary

| Mode / Metric | Precision | Recall (Catch Rate) | F1-Score | Accuracy |
| :--- | :--- | :--- | :--- | :--- |
| **Offline Baseline (`raw_report.md`)** | 96.5% | 47.9% | 0.641 | 73.5% |
| **Production n8n AI Pipeline (`production_n8n_evaluation_report.md`)** | 100.0% | 100.0% | 1.000 | 100.0% |
| **Full DB Audit 171 Records (`full_171_investigations_report.md`)** | 98.2% | 93.1% | 0.955 | 94.2% |

---

## API Endpoints

### Submit Email for Analysis

```bash
POST /webhook/phishing-analysis
Content-Type: multipart/form-data
```

**Body:** binary field named `email` containing the raw `.eml` file.

```bash
curl -X POST http://localhost:5679/webhook/phishing-analysis \
  -F "email=@suspicious-email.eml"
```

### Get Investigation by ID

```bash
GET /api/investigation/{investigation_id}
```

### Get Recent Investigations

```bash
GET /api/dashboard/recent
```

---

## Project Structure

```
phishscope-ai/
├── backend/
│   ├── main.py                     # FastAPI email parser + dashboard/investigation endpoints
│   ├── requirements.txt            # Python dependencies
│   ├── save_investigation.py       # DB helper
│   └── evaluation/                 # Benchmark evaluation harness
│       ├── config.json             # Signal weights & threshold rules
│       ├── datasets.py             # EML loader & payload formatters
│       ├── evaluate.py             # Evaluation test runner
│       ├── scorer.py               # Offline scoring engine
│       ├── data/                   # Manifests & raw email datasets
│       └── results/                # Evaluation reports (.md & .json)
├── docs/
│   ├── API.md                      # Full API contract
│   ├── ARCHITECTURE.md             # Node-by-node workflow walkthrough
│   └── DATABASE_SCHEMA.sql         # PostgreSQL schema
├── screenshots/                    # UI screenshots
├── workflows/
│   └── AI Phishing Email Analysis & Incident Response Platform .json  # n8n workflow export
├── src/
│   ├── components/
│   │   ├── layout/                 # Sidebar, Topbar, Layout
│   │   ├── ui/                     # Card, Badge, Button, Skeleton, SpotlightCard
│   │   ├── dashboard/              # Stat cards, charts, recent table, threat intel
│   │   └── upload/                 # Drag-and-drop, progress bar
│   ├── pages/                      # Dashboard, Upload, AnalysisResult, History
│   ├── services/
│   │   └── api.ts                  # API client (Axios + live endpoints)
│   ├── types/                      # TypeScript interfaces
│   ├── context/                    # Toast notification provider
│   └── utils/                      # Helpers
├── .env.example
├── package.json
├── vite.config.ts
└── README.md
```

---

## Environment Variables

Create a `.env` file:

```env
# Frontend
VITE_N8N_URL=http://localhost:5679
VITE_API_URL=http://localhost:8000

# Backend (FastAPI)
N8N_WEBHOOK_URL=http://localhost:5679/webhook/phishing-analysis
```

---

## Database Schema

See `docs/DATABASE_SCHEMA.sql` for the full schema. Key table:

```sql
CREATE TABLE IF NOT EXISTS investigations (
    id                SERIAL PRIMARY KEY,
    investigation_id  TEXT NOT NULL UNIQUE,
    sender_email      TEXT,
    sender_domain     TEXT,
    recipient_email   TEXT,
    subject           TEXT,
    verdict           TEXT,
    severity          TEXT,
    risk_score        INTEGER,
    mitre_techniques  JSONB,
    iocs              JSONB,
    ai_summary        TEXT,
    report_path       TEXT,
    threat_intel      JSONB,
    timeline          JSONB,
    created_at        TIMESTAMPTZ DEFAULT now(),
    recommendations   JSONB,
    raw_headers       TEXT
);
```

---

## Design

Dark SOC console aesthetic with:
- `#0B1120` card backgrounds
- Inter font for UI text
- JetBrains Mono for data (hashes, IOCs, headers)
- Emerald (green) = Safe, Amber = Suspicious, Red = Malicious
- SpotlightCard (Aceternity-style) mouse tracking effects
- BackgroundBeams gradient animations
- Responsive layout (mobile-friendly)

---

## Documentation

- [API Contract](docs/API.md) — Request/response formats
- [Architecture](docs/ARCHITECTURE.md) — Node-by-node workflow walkthrough
- [Database Schema](docs/DATABASE_SCHEMA.sql) — PostgreSQL table definition

