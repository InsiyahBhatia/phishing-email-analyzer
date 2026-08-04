# API Contract

## Submit an email for analysis

```
POST /webhook/phishing-analysis
Content-Type: multipart/form-data
```

**Body:** binary field named `email`, containing the raw `.eml` (RFC822) file.

```bash
curl -X POST https://<your-n8n-host>/webhook/phishing-analysis \
  -F "email=@suspicious-email.eml"
```

### Success response — `200 OK`

Shape produced by the **Prepare response** node:

```json
{
  "investigation_id": "INV-20260715-299019",
  "sender_email": "\"Microsoft account team\" <no-reply@access-accsecur...>",
  "sender_domain": "access-accsecur...",
  "recipient_email": "phishing@pot",
  "subject": "Microsoft account unusual signin activity",
  "reply_to": "sotrecognizd@gmail.com",
  "return_path": "bounce@thcultarfdes.co.uk",
  "message_id": "<032672b4-77ca-42f8-a036-9711e91bd1f3@...>",
  "verdict": "Malicious",
  "severity": "High",
  "risk_score": 90,
  "confidence": "High",
  "confidence_score": 90,
  "reasoning": "AI-generated, <100 words",
  "executive_summary": "AI-generated, <50 words",
  "ai_summary": "same as executive_summary",
  "auth": {
    "spf": { "result": "PASS|FAIL|UNKNOWN", "raw": "..." },
    "dkim": { "result": "PASS|FAIL|UNKNOWN", "raw": "..." },
    "dmarc": { "result": "PASS|FAIL|UNKNOWN", "raw": "..." }
  },
  "mitre_techniques": [
    { "id": "T1566", "name": "Phishing" }
  ],
  "mitre_str": "T1566 Phishing",
  "recommendations": [
    { "action": "Block sender", "priority": "High", "category": "General" },
    { "action": "Delete email", "priority": "High", "category": "General" }
  ],
  "iocs": {
    "urls": [],
    "domains": [],
    "ips": [],
    "emails": [],
    "attachments": []
  },
  "threat_intel": [
    { "source": "VT", "reputation": "Clean", "detections": 0, "totalEngines": 91, "confidence": 100, "category": "Benign", "checked": "evil-example.net", "error": "" },
    { "source": "OTX", "reputation": "Neutral", "detections": 0, "confidence": 0, "category": "Domain", "pulseCount": 0, "checked": "evil-example.net", "error": "" },
    { "source": "AIP", "reputation": "Suspicious", "detections": 60, "confidence": 53, "category": "GitHub, Inc.", "abuseConfidenceScore": 47, "checked": "185.199.108.153", "error": "" }
  ],
  "raw_headers": "Received: from ...",
  "timeline": [
    { "timestamp": "2026-07-15T17:27:22.000Z", "event": "Email Received" },
    { "timestamp": "2026-07-15T17:27:22.000Z", "event": "IOC Extraction Completed" },
    { "timestamp": "2026-07-15T17:27:22.000Z", "event": "Threat Intelligence Completed" },
    { "timestamp": "2026-07-15T17:27:22.000Z", "event": "AI Analysis Completed" },
    { "timestamp": "2026-07-15T17:27:22.000Z", "event": "Investigation Stored" }
  ],
  "report_path": "/reports/INV-20260715-299019.md",
  "created_at": "2026-07-15T17:27:22.000Z"
}
```

### Error response — `502 Bad Gateway`

Returned by **Respond Parse Error** when the FastAPI parser can't be reached or fails to parse the uploaded file:

```json
{
  "status": "error",
  "error": "email_parse_failed",
  "message": "The FastAPI email parser (host.docker.internal:8000/parse-email) could not be reached or failed to parse the uploaded .eml file.",
  "investigation_id": ""
}
```

## Side effects of a submission

- Always: a row is inserted into `investigations` (see `DATABASE_SCHEMA.sql`), regardless of verdict.
- Conditionally: if `risk_score >= 70`, a Slack message is posted to `#phishing-alerts`.

## Notes for frontend integration

- `mitre_techniques` and `recommendations` are arrays of objects, not raw strings — the dashboard should render `id`/`name` pairs and `action`/`priority`/`category` triples respectively.
- `threat_intel` always has up to 3 entries in a fixed order (`VT`, `OTX`, `AIP`); a missing/failed source still appears with an `error` message and `0` values rather than being omitted.
- Each entry carries the enrichment context that was actually checked (`checked` = the domain/IP queried), plus per-source detail: `totalEngines` (VT engines scanned), `pulseCount` (OTX threat pulses), `abuseConfidenceScore` (AbuseIPDB). `reputation` is `Malicious`/`Suspicious` when detections exist, `Trusted`/`Clean` when the source scanned the IOC and found nothing, `Neutral` when OTX has no pulses, and `Unknown` only when the source returned no usable data.
- There is currently no `GET /investigations` or `GET /investigations/:id` endpoint defined in this workflow — the dashboard's list/detail views read directly from PostgreSQL (via a separate backend/API layer, not shown in this export).
