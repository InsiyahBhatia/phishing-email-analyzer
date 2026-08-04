# Architecture

This document walks the n8n workflow (`workflows/phishing-analysis-workflow.json`) node by node, in execution order, based on the actual node code — not an idealized version of it.

## Pipeline overview

```
Email Intake Webhook
        │
        ▼
FastAPI Email Parser ───(on error)──▶ Respond Parse Error [502]
        │
        ▼
   Extract IOCs
        │
        ▼
    VirusTotal ──▶ VT Transform ──▶ AbuseIPDB ──▶ AlienVault OTX ──▶ OTX Transform ──▶ WHOIS
                                                                                          │
                                                                                          ▼
                                                                                Condense Enrichment
                                                                                          │
                                                                                          ▼
                                                                        AI Agent (Groq llama-3.3-70b)
                                                                     [structured output: Analysis Schema]
                                                                                          │
                                                                                          ▼
                                                                                     Risk Score
                                                                                          │
                                                                                          ▼
                                                                            Threat Intel Summary
                                                                                    │        │
                                                                      ┌─────────────┘        └─────────────┐
                                                                      ▼                                    ▼
                                                              Save to Postgres                       Risk >= 70?
                                                                      │                                    │ (true)
                                                                      ▼                                    ▼
                                                              Prepare response                        Slack Alert
                                                                      │
                                                                      ▼
                                                              Respond to Webhook
```

Note: `Threat Intel Summary` fans out to **both** `Save to Postgres` and `Risk >= 70?` in parallel — the Slack alert does not block or depend on the database write.

## Node-by-node

### 1. Email Intake Webhook
`n8n-nodes-base.webhook` — `POST /phishing-analysis`, response mode `responseNode` (the actual HTTP response is sent later by **Respond to Webhook**, not immediately).

### 2. FastAPI Email Parser
`n8n-nodes-base.httpRequest` → `POST http://host.docker.internal:8000/parse-email`, multipart form-data with the uploaded file under field `email`. 30s timeout. `onError: continueErrorOutput` — on failure it routes to a second output branch instead of halting the workflow.

- **Success branch →** `Extract IOCs`
- **Error branch →** `Respond Parse Error`, which returns HTTP 502 with `{status: 'error', error: 'email_parse_failed', message, investigation_id: ''}`.

The FastAPI service is expected to return structured fields: `from`, `to`, `subject`, `reply_to`, `return_path`, `message_id`, `urls`, `domains`, `ip_addresses`, `emails`, `attachments`, `plain_body`, `raw_headers`, and an `auth` object with `spf`/`dkim`/`dmarc` results.

### 3. Extract IOCs
`n8n-nodes-base.code` — normalizes and deduplicates everything the parser found:
- Dedupes `urls`, derives `domains` from both the parser's own domain list *and* domains extracted from URLs (lowercased, stripped of scheme/path/userinfo/port).
- Dedupes `ip_addresses` and `emails`.
- Builds an `iocs` object (`urls`, `domains`, `ips`, `emails`, `attachments`).
- Picks `primary_domain`, `primary_ip`, `primary_url` (first of each list) — these are what the enrichment calls below actually query.

### 4. VirusTotal
`GET https://www.virustotal.com/api/v3/domains/{primary_domain}`, predefined `virusTotalApi` credential, `neverError: true` (fail-open on HTTP errors), 15s timeout. The URL is built from the first usable extracted domain (junk like `smtp.mailfrom` / `example.*` placeholders filtered out), falling back to the URL host if no clean domain exists. If no IOC can be checked the URL is empty and the node errors out — the transform below records that as an error instead of silently reporting `Unknown / 0 / 0%`.

### 5. VT Transform
Reduces the raw VT response to `{ source, reputation, detections, total_engines, confidence, category, checked, error }`:
- `reputation`: `Malicious` if any malicious detections, `Suspicious` if only suspicious detections, `Trusted` if VT's numeric reputation is `> 0`, `Clean` if VT scanned the IOC (`total > 0`) and nothing was flagged, else `Unknown` (only when there is genuinely no VT data).
- `detections`: `malicious + suspicious` counts from `last_analysis_stats`.
- `total_engines`: all engines that scanned the IOC (`malicious + suspicious + harmless + undetected`).
- `confidence`: percentage of engines agreeing with the reputation verdict — `flagged / total` when flagged, `(total - flagged) / total` when clean (e.g. `0/91` → 100%).
- `category`: "Malware" / "Suspicious" / "Benign" / "No data".
- `checked`: the domain VT actually looked up; `error`: API message when the lookup failed.

### 6. AbuseIPDB
`GET https://api.abuseipdb.com/api/v2/check?ipAddress={primary_ip}&maxAgeInDays=90`, generic HTTP header auth, fail-open, 15s timeout.

### 7. AlienVault OTX
`GET https://otx.alienvault.com/api/v1/indicators/domain/{primary_domain}/general`, predefined `alienVaultApi` credential, fail-open, 15s timeout.

### 8. OTX Transform
Reduces the OTX response to `{ source, reputation, detections, confidence, category, pulse_count, indicator, top_pulses, error }`:
- `reputation`: "Suspicious" if `pulse_info.count > 0`, "Neutral" when OTX responded but has no pulses for the indicator, else "Unknown".
- `detections`: pulse count.
- `confidence`: `min(pulse_count * 10, 100)`.
- `indicator`: the domain OTX actually looked up.
- `top_pulses`: up to 3 matching threat pulses (`id`, `name`, `author`, `tags`).
- `error`: API message when the lookup failed (vs. a legit `0`-pulse result).

### 9. WHOIS
`GET https://rdap.org/domain/{primary_domain}` — public RDAP lookup, no auth, fail-open, 15s timeout.

### 10. Condense Enrichment
`n8n-nodes-base.code` — collapses everything gathered so far (IOCs, VT, AbuseIPDB, OTX, WHOIS) into a single compact object for the LLM: sender/recipient/subject/auth headers, truncated body (first 4000 chars), URL/domain/IP/attachment lists, and simplified `virustotal` / `abuseipdb` / `otx` / `whois` sub-objects (each defensively built with an `error` fallback if the raw response had no usable data).

### 11. AI Agent
`@n8n/n8n-nodes-langchain.agent` — the reasoning step. Receives the condensed enrichment JSON as input and a system prompt instructing it to behave as **a senior SOC analyst specializing in phishing investigations**.

Hard constraints baked into the system prompt:
- `verdict` ∈ `{Safe, Suspicious, Malicious}`
- `risk_score` is an integer 0–100
- `mitre_techniques` and `recommended_actions` are always arrays (never null)
- `reasoning` < 100 words, `executive_summary` < 50 words
- Output must be **only** the 7 allowed fields (`risk_score`, `verdict`, `confidence`, `reasoning`, `executive_summary`, `mitre_techniques`, `recommended_actions`) — it is explicitly told *not* to echo back IOCs/enrichment data
- No markdown, no explanation outside the JSON object

Backed by the **Groq Chat Model** node (`llama-3.3-70b-versatile`), wired in as `ai_languageModel`.

### 12. Analysis Schema
`@n8n/n8n-nodes-langchain.outputParserStructured` — wired into the AI Agent as `ai_outputParser`. Enforces the JSON shape above via a schema example, so the agent's output is guaranteed parseable JSON rather than free text.

### 13. Risk Score
`n8n-nodes-base.code` — the central "assembler" node. Takes the AI Agent's structured `output` plus the original `Extract IOCs` data and produces the full investigation record:
- Generates `investigation_id` as `INV-YYYYMMDD-######` (6-digit random suffix).
- Clamps `risk_score` to `[0, 100]`; if the AI didn't return a verdict, derives one from the score (`≥70` Malicious, `≥40` Suspicious, else Safe).
- Derives `confidence` label (`High ≥80`, `Medium ≥50`, else `Low`) and a numeric `confidence_score` (90 / 60 / 30).
- Derives `severity` (`Critical ≥90`, `High ≥70`, `Medium ≥40`, else `Low`).
- Normalizes `mitre_techniques` into both structured and human-readable (`mitre_str`) forms.
- Wraps each recommended action into `{ action, priority: severity, category: 'General' }`.
- Rebuilds the `iocs` object and a `threatIntel` availability list (checks whether each of VT/OTX/AbuseIPDB actually returned data, wrapped in try/catch so a missing node reference doesn't crash the workflow).
- Builds a 5-step `timeline` (Email Received → IOC Extraction → Threat Intelligence → AI Analysis → Investigation Stored), all timestamped with the same "now".
- Extracts `sender_domain` via regex from the `from` header.
- Computes a `report_path` (`/reports/{investigation_id}.md`) — the markdown report itself isn't generated in this workflow, this is a placeholder path for a future report-writer node.

### 14. Threat Intel Summary
`n8n-nodes-base.code` — pulls the transformed VT/OTX results plus the raw AbuseIPDB response and assembles the final 3-source `threatIntel` array shown on the investigation detail page: `{ source: "VT"|"OTX"|"AIP", reputation, detections, confidence, category, checked, error }` plus per-source detail (`totalEngines`, `pulseCount`, `abuseConfidenceScore`, ...). Real API responses are preserved — a domain scanned by 91 engines with 0 detections shows `Clean / 0 / 91 / 100%` instead of `Unknown / 0 / 0%`, and a source that genuinely failed carries its `error` message. For AbuseIPDB specifically, `reputation` is "Suspicious" if `abuseConfidenceScore > 0` else "Clean", and `confidence` is `100 - abuseConfidenceScore`.

### 15. Save to Postgres
`n8n-nodes-base.postgres` — parameterized `INSERT INTO investigations (...)` (see `DATABASE_SCHEMA.sql`). JSON/array fields (`mitre_techniques`, `iocs`, `threat_intel`, `timeline`, `recommendations`) are `JSON.stringify`'d and cast to `jsonb` in the query. `alwaysOutputData: true` so a write failure still lets the response flow continue.

### 16. Risk >= 70?
`n8n-nodes-base.if` — numeric `gte` comparison of `Risk Score.risk_score` against `70`. True branch → **Slack Alert**. No false branch is wired (nothing happens for lower-risk investigations besides being stored).

### 17. Slack Alert
`n8n-nodes-base.slack` — posts to channel `#phishing-alerts` with a formatted message: 🚨 Phishing Alert, subject, sender, risk score, verdict, MITRE techniques, investigation ID.

### 18. Prepare response
`n8n-nodes-base.code` — merges `Risk Score` output with `Threat Intel Summary` output into the final response payload, filling safe defaults for `auth`, `confidence`, `threat_intel`, etc. if anything upstream was missing, and rebuilds the timeline with the persisted `created_at`.

### 19. Respond to Webhook
`n8n-nodes-base.respondToWebhook` — returns the `Prepare response` payload as HTTP 200 JSON. This is what the React dashboard consumes to render the investigation detail view immediately after submission.

## Error-handling posture

- **Parser failure** → dedicated 502 branch (`Respond Parse Error`), workflow doesn't reach the AI/DB stage at all.
- **Threat intel / WHOIS failures** → fail-open (`neverError: true`); downstream nodes defensively check for missing `.data`/fields and substitute an `error` string or empty defaults, so one dead API doesn't block the investigation.
- **DB write failure** → `alwaysOutputData: true` on the Postgres node keeps the response flow alive even if the insert throws.
