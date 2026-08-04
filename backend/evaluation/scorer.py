"""
scorer.py — the documented threshold rule for the evaluation harness.

PhishScope's ``/parse-email`` endpoint returns structured *evidence* (auth
results, IOCs, headers), not a verdict. To turn evidence into a binary
prediction we apply an explicit, fully-documented rule:

    risk = min(100, sum of weights of every signal that fired)
    flagged = risk >= threshold            (threshold defaults to 50)

Every signal, weight and lookup list lives in ``config.json`` and is printed
in the evaluation report, so the methodology is auditable. This mirrors how
the production n8n pipeline derives its risk score, but runs fully offline
and deterministically (no VirusTotal / Groq API calls).

The scorer is intentionally simple — additive weights, no ML — because the
goal of the harness is to *measure* the tool's detection behavior, and simple
rules are explainable in a SOC context.

Usage
-----
    from scorer import load_config, score_email
    cfg = load_config("config.json")
    result = score_email(parsed_json, cfg)   # -> {risk_score, flagged, reasons, ...}
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

URL_HOST_RE = re.compile(r"[a-z][a-z0-9+.\-]*://([^/\s?#]+)", re.IGNORECASE)
IP_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def load_config(path: str | None = None) -> dict:
    if path is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def url_host(url: str) -> str:
    m = URL_HOST_RE.match(url)
    if not m:
        return ""
    host = m.group(1).split("@")[-1].split(":")[0].lower()
    return host.rstrip(".")


def is_ip_host(host: str) -> bool:
    """True if host is a raw IPv4 literal with valid octets (0-255)."""
    if not IP_RE.match(host):
        return False
    return all(0 <= int(octet) <= 255 for octet in host.split("."))


def header_domain(header: str) -> str:
    m = EMAIL_RE.search(header or "")
    return m.group(0).split("@")[1].lower() if m else ""


def _word_boundary(text: str, phrase: str) -> bool:
    """Case-insensitive word-boundary match (avoids 'amazon' in 'amazonaws.com')."""
    return re.search(r"\b" + re.escape(phrase) + r"\b", text) is not None


def score_email(parsed: dict[str, Any], cfg: dict) -> dict[str, Any]:
    """
    Apply the threshold rule to a single /parse-email JSON object.

    Returns:
        {
          "risk_score": int 0-100,
          "flagged": bool,
          "reasons": [{"rule": str, "weight": int, "detail": str}, ...],
          "signal_counts": {...},
        }
    """
    weights = cfg["weights"]
    reasons: list[dict] = []

    def add(rule: str, weight: int, detail: str) -> None:
        reasons.append({"rule": rule, "weight": weight, "detail": detail})

    # ---- 1. Authentication signals (SPF / DKIM / DMARC) -------------------
    auth = parsed.get("auth") or {}
    for key, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        entry = auth.get(key) or {}
        result = (entry.get("result") or "UNKNOWN").upper()
        raw = (entry.get("raw") or "").lower()
        if result == "FAIL":
            if "softfail" in raw or "neutral" in raw:
                add("auth_softfail", weights["auth_softfail"],
                    f"{label} {raw.upper()} (weak fail)")
            else:
                add("auth_fail_explicit", weights["auth_fail_explicit"],
                    f"{label} failed: {entry.get('raw') or result}")
        elif result != "PASS":
            add("auth_absent", weights["auth_absent"],
                f"{label} not verifiable (no auth data in this sample)")

    # ---- 2. URL signals ----------------------------------------------------
    urls = parsed.get("iocs", {}).get("urls") or []
    ip_host_urls: list[str] = []
    shortener_urls: list[str] = []
    suspicious_tld_urls: list[str] = []
    http_urls: list[str] = []

    for u in urls:
        host = url_host(u)
        if not host:
            continue
        if is_ip_host(host):
            ip_host_urls.append(u)
        elif any(host == s or host.endswith("." + s) for s in cfg["shorteners"]):
            shortener_urls.append(u)
        else:
            tld = host.rsplit(".", 1)[-1] if "." in host else ""
            if tld in cfg["suspicious_tlds"]:
                suspicious_tld_urls.append(u)
        if u.startswith("http://"):
            http_urls.append(u)

    if ip_host_urls:
        add("url_raw_ip", weights["url_raw_ip"],
            f"{len(ip_host_urls)} URL(s) hosted on a raw IP: "
            f"{', '.join(ip_host_urls[:3])}")
    if shortener_urls:
        add("url_shortener", weights["url_shortener"],
            f"{len(shortener_urls)} URL(s) use a link shortener: "
            f"{', '.join(shortener_urls[:3])}")
    if suspicious_tld_urls:
        add("url_suspicious_tld", weights["url_suspicious_tld"],
            f"{len(suspicious_tld_urls)} URL(s) use a suspicious TLD: "
            f"{', '.join(suspicious_tld_urls[:3])}")
    if http_urls:
        add("url_nonhttps", weights["url_nonhttps"],
            f"{len(http_urls)} URL(s) are plain http (no TLS)")

    # ---- 3. Attachment signals ---------------------------------------------
    iocs = parsed.get("iocs") or {}
    filenames = iocs.get("filenames") or []
    extensions = iocs.get("extensions") or []
    dangerous = [e for e in extensions if e in cfg["dangerous_extensions"]]
    if dangerous:
        add("attachment_executable", weights["attachment_executable"],
            f"dangerous attachment extension(s): {', '.join(sorted(dangerous))}")
    for fname in filenames:
        lower = fname.lower()
        tokens = [t for t in lower.split(".") if t]
        if len(tokens) >= 3 and any(
            t in cfg["dangerous_extensions"] for t in tokens[:-1]
        ):
            add("attachment_double_ext", weights["attachment_double_ext"],
                f"double/masked extension in attachment: {fname}")
            break
    archives = [e for e in extensions if e in cfg["archive_extensions"]]
    if archives:
        add("attachment_archive", weights["attachment_archive"],
            f"archive attachment(s): {', '.join(sorted(archives))}")

    # ---- 4. Body/subject text signals --------------------------------------
    body = parsed.get("plain_body") or ""
    html_body = parsed.get("html_body") or ""
    subject = parsed.get("subject") or ""
    text = f"{body} {html_body} {subject}".lower()

    urgent_hits = [p for p in cfg["urgency_phrases"] if _word_boundary(text, p)]
    if urgent_hits:
        add("urgency_language", weights["urgency_language"],
            f"urgency/action cues: {', '.join(urgent_hits[:6])}")

    cred_hits = [p for p in cfg["credential_phrases"] if _word_boundary(text, p)]
    if cred_hits:
        add("credential_request", weights["credential_request"],
            f"credential/data request cues: {', '.join(cred_hits[:6])}")

    html = html_body.lower()
    if "<form" in html and (
        'type="password"' in html or "type='password'" in html
        or "password" in html or "credit card" in html
    ):
        add("html_credential_form", weights["html_credential_form"],
            "HTML form asking for password/credit-card data present")

    # ---- 5. Identity signals -------------------------------------------------
    from_domain = header_domain(parsed.get("from"))
    reply_domain = header_domain(parsed.get("reply_to"))
    if reply_domain and from_domain and reply_domain != from_domain:
        add("reply_to_domain_mismatch", weights["reply_to_domain_mismatch"],
            f"Reply-To domain '{reply_domain}' differs from From domain "
            f"'{from_domain}'")

    return_path_domain = header_domain(parsed.get("return_path"))
    if return_path_domain and from_domain and return_path_domain != from_domain:
        add("return_path_domain_mismatch", weights["return_path_domain_mismatch"],
            f"Return-Path domain '{return_path_domain}' differs from From "
            f"domain '{from_domain}'")

    # Brand impersonation: brand mentioned AND sender domain not official.
    for brand, official_domains in cfg["brands"].items():
        if not _word_boundary(text, brand):
            continue
        official = bool(from_domain) and any(
            from_domain == d or from_domain.endswith("." + d)
            for d in official_domains
        )
        if not official:
            add("brand_impersonation", weights["brand_impersonation"],
                f"message mentions '{brand}' but sender domain "
                f"'{from_domain or '(unknown)'}' is not an official "
                f"{brand} domain")
            break  # report at most one brand hit per email

    # ---- 6. Aggregate ---------------------------------------------------------
    total = sum(r["weight"] for r in reasons)
    risk = min(100, total)
    flagged = risk >= cfg["threshold"]

    return {
        "risk_score": risk,
        "flagged": flagged,
        "reasons": sorted(reasons, key=lambda r: r["weight"], reverse=True),
        "signal_counts": {
            "urls": len(urls),
            "domains": len(iocs.get("domains") or []),
            "ips": len(iocs.get("ips") or []),
            "emails": len(iocs.get("emails") or []),
            "attachments": len(iocs.get("filenames") or []),
            "auth_fail_count": (auth.get("fail_count") or 0),
        },
    }
