# PhishScope — Detection Model & n8n Workflow (Visual Guide)

This document explains **two things** with diagrams:

1. **The detection model** — how a weighted *rule model* (the "ML-with-rules"
   component) is derived, tuned, and measured, plus where the production
   **AI agent** (Groq LLM) fits.
2. **The n8n workflow** — how the 23-node production pipeline is built, wired,
   and deployed.

All arrows, node names, weights, and numbers in this document come from the
actual code (`backend/evaluation/*`, `workflows/*.json`, `backend/main.py`),
not an idealized version of it.

---

## 1. System overview

```mermaid
flowchart LR
    U["User uploads .eml<br/>(React frontend)"] --> FE["src/services/api.ts"]
    FE -->|"POST /webhook/phishing-analysis"| N8N["n8n workflow<br/>(23 nodes)"]
    N8N -->|"POST /parse-email"| PARSER["FastAPI Email Parser<br/>backend/main.py"]
    PARSER -->|"evidence JSON"| N8N
    N8N -->|"IOC lookups"| TI["VirusTotal · OTX ·<br/>AbuseIPDB · WHOIS"]
    TI --> N8N
    N8N -->|"condensed evidence"| LLM["Groq LLM<br/>llama-3.3-70b-versatile"]
    LLM -->|"verdict + risk_score"| N8N
    N8N -->|"INSERT investigation"| DB[("PostgreSQL<br/>investigations")]
    N8N -->|"risk ≥ 70"| SLACK["Slack alert"]
    N8N -->|"investigation JSON"| FE
    DB --> DASH["Dashboard<br/>(React)"]
```

---

## 2. The detection model

PhishScope uses **two layers**:

| Layer | What it is | Where it runs | Cost |
|---|---|---|---|
| **Rule model** (deterministic) | Additive weighted signals + threshold. Fully auditable, offline, free. | `scorer.py` + `config.json` | 0 |
| **AI agent** (production) | Groq LLM that reads condensed evidence and returns a structured verdict. | n8n `AI Agent` node | API tokens |

The rule model is what makes the system **explainable in a SOC context**:
every point of risk is traceable to a named signal with a documented weight.
The AI agent is what makes it **accurate on unstructured text** — the two
complement each other.

### 2.1 Rule-model scoring pipeline

```mermaid
flowchart TD
    A["Email (.eml / raw message)"] --> B["FastAPI parser<br/>main.parse_email"]
    B --> C["Evidence JSON<br/>auth · headers · body · IOCs"]
    C --> D["Signal extractors<br/>scorer.py score_email()"]
    D --> E1["AUTH<br/>SPF · DKIM · DMARC"]
    D --> E2["URL<br/>raw-IP · shortener · TLD · non-HTTPS"]
    D --> E3["ATTACHMENT<br/>exe/scr · double-ext · archive"]
    D --> E4["TEXT<br/>urgency · credential · HTML form"]
    D --> E5["IDENTITY<br/>Reply-To · Return-Path · brand spoof"]
    E1 --> F["weight lookup<br/>config.json"]
    E2 --> F
    E3 --> F
    E4 --> F
    E5 --> F
    F --> G["risk = min(100, Σ weights)<br/>of every signal that fired"]
    G --> H{"risk ≥ threshold<br/>(default 50)"}
    H -->|yes| I["PHISHING — flagged<br/>+ reasons[] for the SOC"]
    H -->|no| J["LEGITIMATE — safe"]
```

### 2.2 The signal groups and their weights

Every rule, weight, and lookup list lives in `backend/evaluation/config.json`
and is printed in the evaluation report — the methodology is auditable.

| Group | Signal (rule) | Weight |
|---|---|---|
| Auth | `auth_fail_explicit` (SPF/DKIM/DMARC hard fail) | 25 |
| Auth | `auth_softfail` (weak fail / neutral) | 12 |
| Auth | `auth_absent` (no auth data) | 4 |
| URL | `url_raw_ip` (URL hosted on raw IPv4) | 40 |
| URL | `url_shortener` (bit.ly, tinyurl, t.co, …) | 20 |
| URL | `url_suspicious_tld` (.tk, .ml, .ga, .xyz, …) | 20 |
| URL | `url_nonhttps` (plain http) | 8 |
| Attachment | `attachment_executable` (.exe, .scr, .js, …) | 45 |
| Attachment | `attachment_double_ext` (masked `file.pdf.exe`) | 30 |
| Attachment | `attachment_archive` (.zip / .rar / .7z) | 10 |
| Text | `credential_request` ("password", "cvv", …) | 25 |
| Text | `urgency_language` ("urgent", "account suspended", …) | 15 |
| Text | `html_credential_form` (form asking for password/card) | 30 |
| Identity | `brand_impersonation` (brand mentioned, non-official domain) | 20 |
| Identity | `reply_to_domain_mismatch` | 20 |
| Identity | `return_path_domain_mismatch` | 10 |

**Threshold:** `config.json → "threshold": 50`. `flagged = risk ≥ threshold`.

### 2.3 "Training" the rule model — the tuning loop

Honest framing: the rule model is **not trained with gradient descent**.
It is a hand-authored weighted rule set whose weights are tuned against a
labeled corpus. The tuning loop below *is* the training process — and unlike
ML training, every change is a one-line edit to `config.json`.

```mermaid
flowchart LR
    A["Labeled corpora<br/>Nazario phishing (2005–2015)<br/>Enron legit (1999–2002)"] --> B["datasets.py<br/>download · filter noise · dedupe"]
    B --> C["Reconstructed .eml files<br/>(or raw mbox for strict mode)"]
    C --> D["build_testset.py<br/>balanced manifest.json<br/>(50/50 phishing/legit)"]
    D --> E["evaluate.py --mode import<br/>score every sample offline"]
    E --> F["Confusion matrix<br/>TP FP FN TN"]
    F --> G["Precision · Recall · F1<br/>+ threshold sweep (30→80)"]
    G --> H{"Good enough<br/>for the SOC?"}
    H -->|no| I["Tune config.json<br/>weights or threshold"]
    I --> E
    H -->|yes| J["Accept + document<br/>→ results/report.md"]
```

Measured outcome of this loop — the offline baseline on the full 20-set:

| Metric | Value |
|---|---|
| TP / FP / FN / TN | 3 / 0 / 7 / 10 |
| Precision | 100% |
| Recall | **30%** |
| F1 | 0.462 |
| Accuracy | 65% |

> The low recall is *diagnostic, not a failure*: these Kaggle snapshots have
> URLs stripped from phishing bodies and no original SPF/DKIM/DMARC headers,
> so the strongest signals can't fire. It's precisely why the production
> pipeline adds the AI agent (section 3).

### 2.4 The AI component (production)

```mermaid
flowchart TD
    SUBGRAPH1["Condense Enrichment<br/>(Code node)"] --> AGENT["AI Agent"]
    subgraph AI["AI Agent node internals"]
        AGENT -->|"structured output"| SCHEMA["Analysis Schema<br/>(outputParserStructured)"]
        SCHEMA -->|"re-prompt on validation"| AGENT
        LM["Groq Chat Model<br/>llama-3.3-70b-versatile"] -->|"language model"| AGENT
    end
    AGENT -->|"JSON output"| RISK["Risk Score (Code node)<br/>verdict · risk_score · confidence<br/>reasoning · MITRE techniques"]
```

The system prompt contracts the agent's output to a strict schema:

| Field | Contract |
|---|---|
| `verdict` | `Safe` \| `Suspicious` \| `Malicious` |
| `risk_score` | integer 0–100 |
| `confidence` | `High` \| `Medium` \| `Low` |
| `reasoning` | ≤ 100 words |
| `executive_summary` | 2–3 sentence SOC summary |
| `red_flags` | `[{detail, weight}]` |
| `recommended_actions` | `[{action, priority: IMMEDIATE/HIGH/SHORT-TERM}]` |
| `mitre_techniques` | `[{id, name}]` (e.g. T1566.002) |

---

## 3. The n8n workflow

The workflow (`workflows/AI Phishing Email Analysis & Incident Response
Platform .json`) has **23 nodes / 19 connections**, wired as a mostly-linear
pipeline with one error branch and one alert branch.

### 3.1 Node graph

```mermaid
flowchart TD
    WH["Email Intake Webhook<br/>POST /webhook/phishing-analysis"] --> PARSE["FastAPI Email Parser<br/>HTTP request → /parse-email"]
    PARSE -->|"error"| ERR["Respond Parse Error<br/>HTTP 502"]
    PARSE --> IOC["Extract IOCs<br/>Code node<br/>urls · domains · ips · emails<br/>+ lookup_domain"]
    IOC --> VT["VirusTotal<br/>domain lookup"]
    VT --> VTT["VT Transform"]
    VTT --> AIP["AbuseIPDB<br/>IP lookup (90-day age)"]
    AIP --> OTX["AlienVault OTX<br/>domain lookup"]
    OTX --> OTXT["OTX Transform"]
    OTXT --> WHOIS["WHOIS"]
    WHOIS --> COND["Condense Enrichment<br/>Code node"]
    COND --> AGENT["AI Agent"]
    AGENT --> RISK["Risk Score<br/>Code node"]
    RISK --> TI["Threat Intel Summary<br/>Code node"]
    TI --> SAVE["Save to Postgres"]
    SAVE --> PREP["Prepare response"]
    PREP --> RESP["Respond to Webhook<br/>investigation JSON"]
    TI --> GATE{"Risk ≥ 70?"}
    GATE -->|true| SLACK["Slack Alert"]
```

Enrichment order is deliberately **domain → IP → whois**:

1. `VirusTotal` resolves the domain reputation (91-engine scan, e.g.
   `enron.com` → Clean, 0/91).
2. `AbuseIPDB` checks the extracted IP (`192.168.6.4` → Clean / no data).
3. `AlienVault OTX` cross-checks the same domain for pulses.
4. `WHOIS` resolves ownership context.

Each transform node (`VT Transform`, `OTX Transform`, `Threat Intel Summary`)
turns a raw API response into honest, minimal output — including an explicit
error message when a source has no data, instead of faking
`Unknown / 0 / 0%`.

### 3.2 Verdict / risk mapping (Risk Score node)

```mermaid
flowchart TD
    A["AI verdict + risk_score"] --> B{"risk_score ≥ 70?"}
    B -->|yes| C["Malicious<br/>+ Slack alert"]
    B -->|no| D{"risk_score ≥ 40?"}
    D -->|yes| E["Suspicious"]
    D -->|no| F["Safe"]
    C --> G["confidence label:<br/>≥80 High · ≥50 Medium · else Low"]
    E --> G
    F --> G
```

> The evaluation harness uses the same boundary:
> `flagged = verdict ∈ {Malicious, Suspicious} or risk_score ≥ 40`
> (`config.json → n8n.risk_threshold`).

### 3.3 How the workflow is built and deployed

The workflow is authored in the **n8n canvas**, exported as JSON, and kept
under version control in `workflows/`. Because n8n keeps two copies of the
workflow in PostgreSQL — the **draft** (`workflow_entity.nodes`) and the
**published/running** version (`workflow_history`) — deploying a change is a
3-step process that this repo automates:

```mermaid
flowchart LR
    A["Edit workflow JSON in repo<br/>workflows/*.json"] --> B["patch_workflow_ti.py<br/>idempotent code-node patches"]
    B --> C["sync_workflow_n8n.py<br/>write draft + published copies<br/>into PostgreSQL"]
    C --> D["restart n8n container<br/>n8n picks up the active version"]
    D --> E["Live webhook<br/>POST /webhook/phishing-analysis"]
```

Key lessons baked into that tooling (from live debugging):

- n8n **expressions** do not support regex literals or multi-statement blocks —
  complex logic (e.g. the `lookup_domain` junk-domain filter) lives in **Code
  nodes** as full JavaScript, and expressions only *reference* the computed
  values.
- The running workflow is the **published** version, not the draft — a sync
  that only updates `workflow_entity` silently changes nothing on the webhook.
- Credential IDs are instance-specific; the sync preserves the running
  instance's credential IDs rather than blindly copying the repo's.

### 3.4 One email, end to end

```mermaid
sequenceDiagram
    participant FE as Frontend (React)
    participant N8N as n8n webhook
    participant FP as FastAPI parser
    participant ENR as VT / OTX / AIP / WHOIS
    participant LLM as Groq llama-3.3-70b
    participant DB as PostgreSQL
    participant SL as Slack

    FE->>N8N: POST .eml (multipart/form-data)
    N8N->>FP: POST /parse-email
    FP-->>N8N: evidence JSON (auth, headers, body, IOCs)
    N8N->>N8N: Extract IOCs + lookup_domain
    N8N->>ENR: domain & IP lookups
    ENR-->>N8N: reputation, detections, confidence
    N8N->>LLM: condensed evidence + schema prompt
    LLM-->>N8N: verdict, risk_score, reasoning, MITRE
    N8N->>DB: INSERT investigation (risk, verdict, threat_intel)
    alt risk_score ≥ 70
        N8N->>SL: Slack alert
    end
    N8N-->>FE: investigation JSON (rendered in AnalysisResult)
```

---

## 4. Evaluation harness & accuracy matrix

The harness (`backend/evaluation/evaluate.py`) runs three modes over a
labeled manifest. The `n8n` mode is the one that exercises the **real**
production pipeline — and the one that taught us the AI-limit constraints:

```mermaid
flowchart LR
    A["manifest.json<br/>20 balanced samples<br/>(10 phishing + 10 legit)"] --> B["evaluate.py --mode n8n<br/>--delay 15 --limit 20"]
    B --> C["_pace(): ≥15s between calls<br/>(Groq tokens/min limit)"]
    C --> D["POST each .eml to live webhook"]
    D --> E["unwrap response JSON<br/>(array / {json:…})"]
    E --> F["n8n_prediction() mapping<br/>verdict or risk ≥ 40 → flagged"]
    F --> G["confusion_counts() + compute_metrics()"]
    G --> H["results/*.json + results/*.md<br/>(per-signal stats, error analysis)"]
```

### 4.1 Measured results

**AI pipeline — balanced 10-set** (`results/n8n_fix_results.json`-style run):

| Metric | Value |
|---|---|
| TP / FP / FN / TN | 5 / 0 / 0 / 5 |
| Precision / Recall | 100% / 100% |
| F1 | 1.000 |
| Accuracy | 100% |

**AI pipeline — full 20-set** (`results/n8n_full20_v2_results.json`):

| Metric | Value |
|---|---|
| Samples analyzed | 20 / 20 (10 phishing + 10 legit) |
| TP / FP / FN / TN | 10 / 1 / 0 / 9 |
| Precision / Recall | 90.9% / 100% |
| F1 | 0.952 |
| Accuracy | 95.0% |
| Errors | 0 (2 transient webhook retries) |

The single false positive is a **label-noise case**: `legit-01541` is an Enron
employee forwarding a *"Win a Billion Dollars!"* lottery-spam email through a
friend-referral service (affiliate URL + raw IP in the body). The corpus
labels Enron inbox mail as legit, but the content genuinely sits on the
spam/phishing boundary — the AI's Malicious verdict is aggressive but not
nonsense.

**Offline rule baseline — full 20-set** (`results/import_full20_results.json`):

| Metric | Value |
|---|---|
| TP / FP / FN / TN | 3 / 0 / 7 / 10 |
| Precision | 100% |
| Recall | 30% |
| F1 | 0.462 |
| Accuracy | 65% |

### 4.2 Reading these numbers honestly

```mermaid
quadrantChart
    title Detection behavior (AI pipeline, full 20-set)
    x-axis "misses" --> "detects"
    y-axis "false alarms" --> "precision"
    quadrant-1 "Good: TP wins"
    quadrant-2 "Noise: FP risk"
    quadrant-3 "Blind spot: FN risk"
    quadrant-4 "Over-cautious"
    "AI pipeline": [0.97, 0.90]
    "Offline rule": [0.30, 0.95]
```

- The **100% recall** on the completed 20-set is real and the headline SOC
  metric; precision sits at 90.9% due to the single lottery-spam false
  positive (label noise).
- The **rule model alone misses 7/10 phishing** on this corpus because URLs
  were stripped and auth headers are absent — the AI agent is what carries
  recall in production.
- Old corpora (Nazario 2005–2015, Enron 1999–2002), no URL reputation
  pressure, and non-deterministic LLM verdicts mean these are a
  **trustworthy-signal check, not a production SLA**.

---

## 5. Where everything lives

| Concern | File |
|---|---|
| Rule model (weights, threshold, lists) | `backend/evaluation/config.json` |
| Rule scorer | `backend/evaluation/scorer.py` |
| Email parser | `backend/main.py` (`parse_email`) |
| Dataset sourcing / .eml reconstruction | `backend/evaluation/datasets.py` |
| Test-set builder (balanced manifest) | `backend/evaluation/build_testset.py` |
| Evaluation harness (3 modes) | `backend/evaluation/evaluate.py` |
| n8n workflow definition | `workflows/AI Phishing Email Analysis & Incident Response Platform .json` |
| Workflow patch (idempotent) | `backend/evaluation/patch_workflow_ti.py` |
| Workflow → PostgreSQL sync (draft + published) | `backend/evaluation/sync_workflow_n8n.py` |
| Investigation persistence | `backend/save_investigation.py` |
| Frontend analysis view | `src/pages/AnalysisResult.tsx`, `src/components/analysis/*` |

Related docs: [`ARCHITECTURE.md`](ARCHITECTURE.md) (node-by-node walkthrough),
[`API.md`](API.md), `backend/evaluation/README.md` (methodology).
