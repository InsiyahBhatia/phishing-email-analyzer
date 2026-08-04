"""
PhishScope AI — Email Parser Service
FastAPI endpoint that parses .eml files and returns structured JSON.
Run: uvicorn main:app --host 0.0.0.0 --port 8000 --reload
"""

import email
import email.policy
import hashlib
import json
import re
import subprocess
from email import policy
from email.parser import BytesParser
from typing import Any

from fastapi import FastAPI, File, Form, UploadFile, Request
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="PhishScope Email Parser", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

URL_RE = re.compile(
    r"https?://[^\s<>\"')\]>]+|"
    r"ftp://[^\s<>\"')\]>]+",
    re.IGNORECASE,
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
SHA1_RE = re.compile(r"\b[A-Fa-f0-9]{40}\b")
MD5_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def refang(text: str) -> str:
    return (
        text.replace("hxxps", "https")
        .replace("hxxp", "http")
        .replace("hXXp", "http")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
        .replace("[dot]", ".")
        .replace("(dot)", ".")
        .replace(" dot ", ".")
        .replace("[:]", ":")
        .replace("[/]", "/")
    )


def extract_urls(text: str) -> list[str]:
    urls = []
    for m in URL_RE.finditer(refang(text)):
        u = m.group(0).rstrip(".,;:!?)")
        if u not in urls:
            urls.append(u)
    return urls


def extract_domains(text: str) -> list[str]:
    domains = []
    for m in EMAIL_RE.finditer(refang(text)):
        d = m.group(0).split("@")[1].lower()
        if d not in domains:
            domains.append(d)
    for url in extract_urls(text):
        try:
            host = url.split("://", 1)[1].split("/")[0].split("?")[0].split("#")[0]
            host = host.split("@")[-1].split(":")[0].lower()
            if "." in host and host not in domains:
                domains.append(host)
        except Exception:
            pass
    return domains


def extract_ips(text: str) -> list[str]:
    ips = []
    for m in IP_RE.finditer(text):
        ip = m.group(0)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts) and ip not in ips:
            ips.append(ip)
    return ips


def extract_emails(text: str) -> list[str]:
    emails = []
    for m in EMAIL_RE.finditer(text):
        e = m.group(0).lower()
        if e not in emails:
            emails.append(e)
    return emails


def extract_hashes(text: str) -> dict:
    sha256 = list(set(SHA256_RE.findall(text)))
    sha1 = list(set(SHA1_RE.findall(text)))
    md5 = list(set(MD5_RE.findall(text)))
    # Remove sha256 entries that are also sha1 (avoid false positives)
    sha1 = [h for h in sha1 if h not in sha256]
    md5 = [h for h in md5 if h not in sha256 and h not in sha1]
    return {"sha256": sha256, "sha1": sha1, "md5": md5}


def get_auth_results(msg: email.message.Message) -> dict:
    ar_raw = msg.get("Authentication-Results", "")
    spf_raw = msg.get("Received-SPF", "")
    dkim_sig = msg.get("DKIM-Signature", "absent")

    def parse_verdict(header: str, key: str) -> str:
        idx = header.lower().find(key + "=")
        if idx < 0:
            return ""
        rest = header[idx + len(key) + 1 :].strip()
        return rest.split()[0].split(";")[0].split("(")[0].strip()

    spf = parse_verdict(ar_raw, "spf") or spf_raw.split()[0] if spf_raw else ""
    dkim = parse_verdict(ar_raw, "dkim")
    dmarc = parse_verdict(ar_raw, "dmarc")

    def normalize(v: str) -> str:
        if not v:
            return "unknown"
        v_lower = v.lower()
        if "pass" in v_lower:
            return "pass"
        return "fail"

    spf_n = normalize(spf)
    dkim_n = normalize(dkim)
    dmarc_n = normalize(dmarc)

    failures = []
    if spf_n != "pass":
        failures.append(f"SPF {spf or 'not present'}: sending IP not authorized by domain SPF record.")
    if dkim_n != "pass":
        failures.append(f"DKIM {dkim or 'no signature'}: message signature missing or failed.")
    if dmarc_n != "pass":
        failures.append(f"DMARC {dmarc or 'not present'}: alignment/policy evaluation failed.")

    return {
        "spf": {"result": spf_n.upper(), "raw": spf},
        "dkim": {"result": dkim_n.upper(), "raw": dkim if dkim else dkim_sig},
        "dmarc": {"result": dmarc_n.upper(), "raw": dmarc},
        "failures": failures,
        "fail_count": (0 if spf_n == "pass" else 1)
        + (0 if dkim_n == "pass" else 1)
        + (0 if dmarc_n == "pass" else 1),
    }


def parse_email(msg: email.message.Message) -> dict[str, Any]:
    """Recursively parse a MIME email message."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))

            if content_type.startswith("multipart/"):
                continue

            payload = part.get_payload(decode=True)
            if payload is None:
                continue

            filename = part.get_filename()
            is_attachment = "attachment" in disposition or (
                filename and filename.strip()
            ) or (
                content_type.startswith("application/")
                and "json" not in content_type
            )

            if is_attachment and filename:
                attachments.append(
                    {
                        "filename": filename,
                        "contentType": content_type,
                        "size": len(payload),
                        "sha256": sha256_bytes(payload),
                        "contentBase64": __import__("base64").b64encode(payload).decode(),
                    }
                )
            elif content_type == "text/html":
                charset = part.get_content_charset() or "utf-8"
                html_parts.append(payload.decode(charset, errors="replace"))
            else:
                charset = part.get_content_charset() or "utf-8"
                plain_parts.append(payload.decode(charset, errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            content_type = msg.get_content_type()
            charset = msg.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace")
            if content_type == "text/html":
                html_parts.append(text)
            else:
                plain_parts.append(text)

    plain_body = "\n----\n".join(plain_parts)
    html_body = "\n".join(html_parts)
    full_text = f"{plain_body} {html_body}"

    urls = extract_urls(full_text)
    domains = extract_domains(full_text)
    ips = extract_ips(full_text)
    emails_found = extract_emails(full_text)
    hashes = extract_hashes(full_text)

    # Add sender/recipient domains
    from_header = msg.get("From", "")
    to_header = msg.get("To", "")
    for addr in [from_header, to_header]:
        match = EMAIL_RE.search(addr)
        if match:
            d = match.group(0).split("@")[1].lower()
            if d not in domains:
                domains.append(d)

    return {
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "subject": msg.get("Subject", ""),
        "date": msg.get("Date", ""),
        "reply_to": msg.get("Reply-To", ""),
        "return_path": msg.get("Return-Path", ""),
        "message_id": msg.get("Message-ID", ""),
        "authentication_results": msg.get("Authentication-Results", ""),
        "received_spf": msg.get("Received-SPF", ""),
        "dkim_signature": "present" if msg.get("DKIM-Signature") else "absent",
        "plain_body": plain_body,
        "html_body": html_body,
        "attachments": attachments,
        "auth": get_auth_results(msg),
        "iocs": {
            "urls": urls,
            "domains": domains,
            "ips": ips,
            "emails": emails_found,
            "sha256": hashes["sha256"],
            "sha1": hashes["sha1"],
            "md5": hashes["md5"],
            "filenames": [a["filename"] for a in attachments],
            "extensions": list(
                set(
                    a["filename"].rsplit(".", 1)[-1].lower()
                    for a in attachments
                    if "." in a["filename"]
                )
            ),
        },
        "raw_headers": "\n".join(
            f"{k}: {v}" for k, v in msg.items()
        ),
    }


@app.post("/parse-email")
async def parse_email_endpoint(request: Request):
    import time
    import random

    form = await request.form()
    upload = form.get("file") or form.get("email")
    if upload is None:
        return {"error": "No file provided. Send as 'file' or 'email' form field."}

    content = await upload.read()
    msg = BytesParser(policy=email.policy.default).parsebytes(content)
    parsed = parse_email(msg)
    parsed["filename"] = upload.filename
    parsed["id"] = f"INV-{int(time.time())}-{random.randint(1000, 9999)}"
    return parsed


@app.get("/health")
async def health():
    return {"status": "ok"}


def _query_postgres(sql: str) -> list[dict]:
    """Query PostgreSQL via docker exec (works without direct DB access)."""
    try:
        result = subprocess.run(
            ["docker", "exec", "n8n-postgres", "psql", "-U", "postgres",
             "-d", "phishing_analysis", "-t", "-A", "-c", sql],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return []
        lines = [l for l in result.stdout.strip().split("\n") if l.strip()]
        return lines
    except Exception:
        return []


@app.get("/api/dashboard/stats")
async def dashboard_stats():
    """Return aggregated investigation statistics."""
    lines = _query_postgres("SELECT COUNT(*) FROM investigations;")
    total = int(lines[0]) if lines else 0

    lines = _query_postgres("SELECT verdict, COUNT(*) FROM investigations GROUP BY verdict;")
    breakdown = {"malicious": 0, "suspicious": 0, "safe": 0}
    for line in lines:
        parts = line.split("|")
        if len(parts) == 2:
            v = parts[0].strip().lower()
            c = int(parts[1])
            if v in breakdown:
                breakdown[v] = c

    lines = _query_postgres("SELECT COALESCE(AVG(risk_score), 0) FROM investigations;")
    avg_risk = round(float(lines[0])) if lines else 0

    return {
        "totalInvestigations": total,
        "malicious": breakdown["malicious"],
        "suspicious": breakdown["suspicious"],
        "safe": breakdown["safe"],
        "averageRiskScore": avg_risk,
    }


@app.get("/api/dashboard/recent")
async def dashboard_recent():
    """Return recent investigations for the dashboard table."""
    lines = _query_postgres(
        "SELECT investigation_id, sender_email, subject, verdict, risk_score, "
        "severity, created_at FROM investigations ORDER BY id DESC LIMIT 10;"
    )
    results = []
    for line in lines:
        parts = line.split("|")
        if len(parts) >= 7:
            results.append({
                "id": parts[0],
                "sender": parts[1],
                "subject": parts[2],
                "verdict": parts[3].lower(),
                "riskScore": int(parts[4]) if parts[4] else 0,
                "status": "completed",
                "date": parts[6],
            })
    return results


@app.get("/api/dashboard/verdicts")
async def dashboard_verdicts():
    """Return verdict breakdown for charts."""
    lines = _query_postgres(
        "SELECT verdict, COUNT(*) FROM investigations GROUP BY verdict ORDER BY COUNT(*) DESC;"
    )
    results = []
    for line in lines:
        parts = line.split("|")
        if len(parts) == 2:
            results.append({"verdict": parts[0].strip().lower(), "count": int(parts[1])})
    return results


@app.get("/api/dashboard/risk-distribution")
async def dashboard_risk_distribution():
    """Return risk score distribution for charts."""
    lines = _query_postgres(
        "SELECT CASE "
        "WHEN risk_score >= 70 THEN 'High (70-100)' "
        "WHEN risk_score >= 40 THEN 'Medium (40-69)' "
        "ELSE 'Low (0-39)' END AS bucket, "
        "COUNT(*) FROM investigations GROUP BY bucket ORDER BY bucket;"
    )
    results = []
    for line in lines:
        parts = line.split("|")
        if len(parts) == 2:
            results.append({"bucket": parts[0], "count": int(parts[1])})
    return results


@app.get("/api/dashboard/mitre-frequency")
async def dashboard_mitre_frequency():
    """Return MITRE technique frequency across all investigations."""
    lines = _query_postgres(
        "SELECT jsonb_array_elements(mitre_techniques)->>'id' AS tid, "
        "jsonb_array_elements(mitre_techniques)->>'name' AS tname "
        "FROM investigations WHERE mitre_techniques IS NOT NULL AND mitre_techniques != '[]'::jsonb;"
    )
    freq: dict[str, dict] = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) == 2 and parts[0].strip():
            tid = parts[0].strip()
            tname = parts[1].strip() if len(parts) > 1 else tid
            if tid not in freq:
                freq[tid] = {"techniqueId": tid, "techniqueName": tname, "count": 0}
            freq[tid]["count"] += 1
    return sorted(freq.values(), key=lambda x: x["count"], reverse=True)


@app.get("/api/dashboard/ioc-stats")
async def dashboard_ioc_stats():
    """Return IOC type distribution across all investigations."""
    lines = _query_postgres(
        "SELECT iocs FROM investigations WHERE iocs IS NOT NULL AND iocs != '{}'::jsonb;"
    )
    counts: dict[str, int] = {}
    for line in lines:
        import json as _json
        try:
            obj = _json.loads(line) if line.strip().startswith("{") else {}
            for key in ["urls", "domains", "ips", "emails", "attachments", "sha256", "filenames"]:
                arr = obj.get(key, [])
                if arr:
                    counts[key] = counts.get(key, 0) + len(arr)
        except Exception:
            pass
    return [{"type": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)]


@app.get("/api/investigation/{investigation_id}")
async def get_investigation(investigation_id: str):
    """Return a single investigation by ID."""
    try:
        result = subprocess.run(
            ["docker", "exec", "n8n-postgres", "psql", "-U", "postgres",
             "-d", "phishing_analysis", "-t", "-A", "-c",
             "SELECT json_build_object("
             "'id', investigation_id, "
             "'sender', sender_email, "
             "'senderDomain', sender_domain, "
             "'recipient', recipient_email, "
             "'subject', subject, "
             "'verdict', verdict, "
             "'severity', severity, "
             "'riskScore', risk_score, "
             "'risk_score', risk_score, "
             "'mitreTechniques', COALESCE(mitre_techniques, '[]'::jsonb), "
             "'iocs', COALESCE(iocs, '{}'::jsonb), "
             "'aiSummary', COALESCE(ai_summary, ''), "
             "'reportPath', COALESCE(report_path, ''), "
             "'threatIntel', COALESCE(threat_intel, '[]'::jsonb), "
             "'timeline', COALESCE(timeline, '[]'::jsonb), "
             "'createdAt', created_at, "
             "'recommendations', COALESCE(recommendations, '[]'::jsonb), "
             "'rawHeaders', COALESCE(raw_headers, '')"
             ") FROM investigations WHERE investigation_id = '"
             + investigation_id + "';"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return {"error": "Database query failed"}
        lines = [l for l in result.stdout.strip().split("\n") if l.strip()]
        if not lines:
            return {"error": "Investigation not found"}
        return json.loads(lines[0])
    except Exception as e:
        return {"error": str(e)}
