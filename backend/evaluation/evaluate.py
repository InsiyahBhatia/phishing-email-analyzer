"""
evaluate.py — run the PhishScope analyzer over a labeled test set and report
precision / recall / F1 / specificity / accuracy plus per-signal breakdowns.

Analysis modes
--------------
* ``--mode import`` (default): parse each .eml in-process with the exact same
  parser the FastAPI endpoint uses (``main.parse_email``). No server needed.
  The verdict comes from the documented threshold rule in ``config.json``
  (see scorer.py / README.md).
* ``--mode http``: POST each .eml to a running parser
  (``--base-url http://localhost:8000``), then the same threshold rule.
* ``--mode n8n``: **the production pipeline** — POST each .eml to the live
  n8n webhook (parser -> VirusTotal/OTX/AbuseIPDB/WHOIS enrichment -> Groq
  LLM verdict -> risk score). Binary prediction from the workflow's own
  verdict/risk_score via the documented mapping in ``config.json`` ("n8n"
  section). Requires n8n + Postgres + API credentials, and consumes real
  API quota (VT/OTX/Groq) — keep the sample count small.

Usage
-----
    python evaluation/evaluate.py --manifest evaluation/data/testset/manifest.json
    python evaluation/evaluate.py --mode http --limit 50
    python evaluation/evaluate.py --mode n8n --limit 30 --delay 12
    python evaluation/evaluate.py --threshold 60   # tune the local flag threshold

Outputs
-------
    * console summary
    * --out-json   results JSON (every prediction + metrics)
    * --out-report markdown report (metrics, confusion matrix, per-signal
      analysis, top false positives / false negatives)

SOC note: recall is the headline metric — a missed phishing email (FN) can
lead to a breach, whereas false alarms (FP) are analyst noise.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import json
import os
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.parser import BytesParser
from pathlib import Path

# Make `backend/` importable regardless of CWD (so `import main` works).
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import scorer  # noqa: E402

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# --------------------------------------------------------------------------
# rate-limit pacing (n8n mode)
# --------------------------------------------------------------------------
_pacing_lock = threading.Lock()
_last_request_at = 0.0


def _pace(delay: float) -> None:
    """Space out outgoing webhook calls so API rate limits are respected.

    n8n mode runs the real production pipeline, which calls Groq (LLM) and
    VirusTotal/OTX/AbuseIPDB per sample. Those services rate-limit by tokens/
    minute; bursting concurrent requests trips them (observed: Groq 429s).
    """
    global _last_request_at
    if delay <= 0:
        return
    with _pacing_lock:
        now = time.monotonic()
        wait = _last_request_at + delay - now
        if wait > 0:
            time.sleep(wait)
        _last_request_at = time.monotonic()


# --------------------------------------------------------------------------
# analysis
# --------------------------------------------------------------------------
def parse_eml_import(content: bytes) -> dict:
    from main import parse_email  # import lazily; FastAPI app is heavy-ish

    msg = BytesParser(policy=email.policy.default).parsebytes(content)
    return parse_email(msg)


def parse_eml_n8n(base_url: str, webhook_path: str, content: bytes,
                  timeout: int = 180) -> dict:
    """POST a .eml to the live n8n webhook and unwrap the response.

    Mirrors the frontend (src/services/api.ts): the webhook response may be
    an array or wrapped in {json: {...}}, so we unwrap until we reach the
    actual investigation object.
    """
    boundary = "----phishscope-eval-n8n-boundary"
    parts = [
        f"--{boundary}\r\n".encode(),
        b"Content-Disposition: form-data; name=\"email\"; filename=\"sample.eml\"\r\n",
        b"Content-Type: message/rfc822\r\n\r\n",
        content,
        b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{webhook_path}",
        data=b"".join(parts),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    import time as _time
    t0 = _time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if isinstance(data, list) and data:
        data = data[0]
    while isinstance(data, dict) and isinstance(data.get("json"), dict):
        data = data["json"]
    if not isinstance(data, dict):
        data = {}
    data["_latency_s"] = round(_time.perf_counter() - t0, 2)
    return data


def n8n_prediction(resp: dict, cfg: dict) -> dict:
    """Apply the documented n8n mapping rule to a webhook response."""
    n8n = cfg.get("n8n", {})
    flag_verdicts = [v.lower() for v in n8n.get("flag_verdicts", ["malicious", "suspicious"])]
    verdict = str(resp.get("verdict") or "").lower()
    raw_risk = resp.get("risk_score")
    if raw_risk is None:
        raw_risk = resp.get("riskScore")
    try:
        risk = int(float(raw_risk))
    except (TypeError, ValueError):
        risk = 0
    risk = max(0, min(100, risk))
    flagged = verdict in flag_verdicts or risk >= n8n.get("risk_threshold", 40)

    ti = resp.get("threatIntel") or resp.get("threat_intel") or []
    mitre = resp.get("mitreTechniques") or resp.get("mitre_techniques") or []
    iocs = resp.get("iocs") or {}
    n_iocs = len(iocs) if isinstance(iocs, list) else sum(
        len(v) for v in iocs.values() if isinstance(v, list)
    )
    summary = (resp.get("executive_summary") or resp.get("aiSummary")
               or resp.get("ai_summary") or "")
    reasons = [{
        "rule": "n8n_ai_verdict",
        "weight": risk,
        "detail": (f"AI verdict={verdict or 'n/a'}, risk={risk}, "
                    f"confidence={resp.get('confidence') or resp.get('confidence_label') or 'n/a'}"),
    }]
    if summary:
        reasons.append({"rule": "n8n_ai_summary", "weight": 0,
                        "detail": summary[:200]})
    return {
        "pred": flagged,
        "risk": risk,
        "reasons": reasons,
        "signal_counts": {
            "threat_intel_entries": len(ti) if isinstance(ti, list) else 0,
            "mitre_techniques": len(mitre) if isinstance(mitre, list) else 0,
            "ioc_count": n_iocs,
            "latency_s": resp.get("_latency_s"),
            "retries": resp.get("_n_retries"),
        },
    }


def parse_eml_http(base_url: str, content: bytes) -> dict:
    boundary = "----phishscope-eval-boundary"
    parts = [
        f"--{boundary}\r\n".encode(),
        b"Content-Disposition: form-data; name=\"email\"; filename=\"sample.eml\"\r\n",
        b"Content-Type: message/rfc822\r\n\r\n",
        content,
        b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/parse-email",
        data=b"".join(parts),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def analyze_sample(path: str, mode: str, base_url: str | None,
                   n8n_path: str = "/webhook/phishing-analysis") -> dict:
    """Returns {'ok': True, 'parsed': {...}} or {'ok': False, 'error': '...'}."""
    try:
        with open(path, "rb") as fh:
            content = fh.read()
        if mode == "import":
            parsed = parse_eml_import(content)
        elif mode == "http":
            parsed = parse_eml_http(base_url or "http://localhost:8000", content)
        else:  # n8n — retry with backoff: Groq 429 rate limits and other
            # LLM/enrichment failures are transient
            parsed = None
            last_err: Exception | None = None
            n_retries = 0
            for attempt in range(3):
                try:
                    parsed = parse_eml_n8n(base_url or "http://localhost:5679",
                                           n8n_path, content)
                    if parsed:  # non-empty dict
                        break
                    parsed = None
                    last_err = ValueError("empty webhook response")
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
                    parsed = None
                if attempt < 2:
                    n_retries += 1
                    msg = f"{type(last_err).__name__}: {last_err}".lower()
                    if any(k in msg for k in ("rate limit", "too many requests",
                                              "429", "quota")):
                        wait = 30 * (attempt + 1)  # Groq 429: back off harder
                    else:
                        wait = 3 * (attempt + 1)
                    print(f"      (retry {attempt + 1}/2 in {wait}s: {str(last_err)[:110]})")
                    time.sleep(wait)
            if parsed is None:
                raise last_err or ValueError("empty webhook response")
            parsed["_n_retries"] = n_retries
        return {"ok": True, "parsed": parsed}
    except Exception as exc:  # noqa: BLE001 - record per-sample errors
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# --------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------
def confusion_counts(predictions: list[dict]) -> dict:
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for p in predictions:
        actual, pred = p["label"], p["pred"]
        if actual == "phishing" and pred:
            counts["TP"] += 1
        elif actual == "legit" and pred:
            counts["FP"] += 1
        elif actual == "phishing" and not pred:
            counts["FN"] += 1
        else:
            counts["TN"] += 1
    return counts


def safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def compute_metrics(counts: dict) -> dict:
    tp, fp, fn, tn = counts["TP"], counts["FP"], counts["FN"], counts["TN"]
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = safe_div(2 * precision * recall, precision + recall)
    specificity = safe_div(tn, tn + fp)
    accuracy = safe_div(tp + tn, tp + tn + fp + fn)
    balanced = (recall + specificity) / 2
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "specificity": round(specificity, 4),
        "accuracy": round(accuracy, 4),
        "balanced_accuracy": round(balanced, 4),
    }


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------
def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def build_report(
    metrics: dict,
    counts: dict,
    predictions: list[dict],
    rule_stats: dict[str, dict],
    cfg: dict,
    meta: dict,
) -> str:
    fps = [p for p in predictions if p["pred"] and p["label"] != "phishing"]
    fns = [p for p in predictions if not p["pred"] and p["label"] == "phishing"]
    fps.sort(key=lambda p: -p["risk"])
    fns.sort(key=lambda p: -p["risk"])

    lines = [
        "# PhishScope Benchmark Evaluation Report",
        "",
        f"- **Timestamp:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Samples Tested:** {meta['n_total']} ({meta['n_phishing']} Phishing / {meta['n_legit']} Legitimate)",
        f"- **Execution Mode:** `{meta['mode']}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| True Positives (phishing correctly flagged) | {counts['TP']} |",
        f"| False Positives (legit flagged) | {counts['FP']} |",
        f"| False Negatives (phishing missed) | {counts['FN']} |",
        f"| True Negatives (legit correctly passed) | {counts['TN']} |",
        f"| **Precision** = TP/(TP+FP) | **{pct(metrics['precision'])}** |",
        f"| **Recall** = TP/(TP+FN) | **{pct(metrics['recall'])}** |",
        f"| **F1** | **{metrics['f1']:.3f}** |",
        f"| Specificity = TN/(TN+FP) | {pct(metrics['specificity'])} |",
        f"| Accuracy | {pct(metrics['accuracy'])} |",
        f"| Balanced accuracy | {pct(metrics['balanced_accuracy'])} |",
        "",
        "## Confusion matrix",
        "",
        "| | Predicted: Phishing | Predicted: Safe |",
        "|---|---|---|",
        f"| **Actual: Phishing** | TP = {counts['TP']} | FN = {counts['FN']} |",
        f"| **Actual: Legitimate** | FP = {counts['FP']} | TN = {counts['TN']} |",
        "",
        "## Threshold sweep (precision/recall tradeoff)",
        "",
        "| Threshold | Precision | Recall | F1 | FP | FN |",
        "|---|---|---|---|---|---|",
    ]
    for s in meta.get("sweep", []):
        lines.append(
            f"| {s['threshold']} | {pct(s['precision'])} | {pct(s['recall'])} | "
            f"{s['f1']:.3f} | {s['fp']} | {s['fn']} |"
        )
    sw = meta.get("sweep") or []
    lines += [
        "",
        "> Operating-point note: pick the threshold your SOC's noise tolerance "
        "allows. On this test set, threshold 30 trades precision down to "
        f"{pct(sw[0]['precision']) if sw else 'n/a'} for a recall of "
        f"{pct(sw[0]['recall']) if sw else 'n/a'} - the recall-priority "
        "default for a SOC would sit on the left side of this curve.",
        "",
        "## Analysis rule (documented methodology)",
        "",
    ]
    if meta["mode"] == "n8n":
        n8n = cfg.get("n8n", {})
        lines.append(f"`{n8n.get('description', '')}`")
        lines += [
            "",
            "| Setting | Value |",
            "|---|---|",
            f"| Flag verdicts | {', '.join(n8n.get('flag_verdicts', []))} |",
            f"| Risk threshold | {n8n.get('risk_threshold')} |",
            f"| Webhook | POST `{n8n.get('webhook_path', '')}` |",
            "",
            "> This mode exercises the production pipeline end-to-end and "
            "> consumes real API quota. The LLM verdict is non-deterministic, "
            "> so small run-to-run variance is expected.",
        ]
    else:
        lines.append(f"`{cfg['description']}`")
        lines += ["", "| Signal | Weight |", "|---|---|"]
        for rule, weight in sorted(cfg["weights"].items(),
                                   key=lambda kv: kv[1], reverse=True):
            lines.append(f"| `{rule}` | {weight} |")
    lines += [
        "",
        "> In a SOC context **recall is the priority**: a missed phishing email "
        "(FN) can become a breach, while false alarms (FP) are analyst noise. "
        "If you must trade precision for recall, raise recall and accept "
        "more FPs - then tune the threshold in `config.json` or use "
        "`evaluate.py --sweep` to see the tradeoff curve.",
        "",
        "## Data sources & known limitations",
        "",
    ]
    for src in meta.get("sources", []):
        note = src.get("note") or ""
        lines.append(f"- **{src.get('kind', '?')}** (`{src.get('dataset', '')}`): {note}")
    lines += [
        "",
        "- **URL stripping (measured):** in this Kaggle snapshot the phishing "
        "bodies had their URLs removed by the dataset creator (the `urls` "
        "column holds only a count). ~87% of phishing samples therefore "
        "contain no URL text, so URL-based signals are under-testable here; "
        "recall reflects text + identity signals only. Use raw `.eml` corpora "
        "(README section 2) to exercise URL signals end-to-end.",
        "- **Auth headers absent:** reconstructed `.eml` files carry no original "
        "SPF/DKIM/DMARC headers -> auth signals report `absent` (weight 4).",
        "- **Corpus age:** Nazario ~2005-2015, Enron ~1999-2002. Techniques and "
        "legitimate-mail norms have shifted since.",
        "",
        "## Per-signal analysis",
        "",
        "| Signal | Fired on phishing | Fired on legit | Precision of signal |",
        "|---|---|---|---|",
    ]
    for rule in sorted(rule_stats, key=lambda r: -rule_stats[r]["total"]):
        s = rule_stats[rule]
        lines.append(
            f"| `{rule}` | {s['phishing']} | {s['legit']} | "
            f"{pct(s['precision'])} |"
        )
    lines += [
        "",
        "## Error analysis",
        "",
        f"### False positives (legitimate flagged as phishing) — top {meta['top_errors']} by risk",
        "",
    ]
    if fps:
        for p in fps:
            reasons = "; ".join(r["rule"] for r in p["reasons"][:4]) or "(no signals)"
            lines.append(
                f"1. `{p['id']}` risk={p['risk']} — {reasons}"
            )
    else:
        lines.append("None. ✔")
    lines += [
        "",
        f"### False negatives (phishing missed) — top {meta['top_errors']} by risk",
        "",
    ]
    if fns:
        for p in fns:
            reasons = "; ".join(r["rule"] for r in p["reasons"][:4]) or "(no signals)"
            lines.append(
                f"1. `{p['id']}` risk={p['risk']} — {reasons}"
            )
    else:
        lines.append("None. ✔")
    lines += [
        "",
        "## Notes & limitations",
        "",
        "- Corpus noise: Nazario folder-metadata rows and empty/tiny bodies "
        "were filtered (documented data cleaning).",
        "- Label noise: public corpora are not perfectly labeled; some "
        "borderline samples will be misclassified by *any* tool.",
    ]
    if meta["mode"] == "n8n":
        lines += [
            "- **n8n mode specifics:** each sample is analyzed by the live "
            "workflow (parser -> VirusTotal/OTX/AbuseIPDB/WHOIS -> Groq LLM). "
            "If enrichment credentials are missing the workflow degrades "
            "gracefully (enrichment nodes are non-erroring) but precision/recall "
            "will reflect that gap. LLM verdicts are non-deterministic.",
            "- **API costs:** this run consumed real VirusTotal/OTX/AbuseIPDB "
            "and Groq quota and wrote investigations to PostgreSQL.",
            "- The local threshold rule (config.json weights) is v1 and was not "
            "tuned against this test set; compare this run against it as the "
            "offline baseline (--mode import).",
        ]
    else:
        lines += [
            "- This mode measures the **parser + threshold rule** only. The "
            "production pipeline (VirusTotal/OTX enrichment + LLM verdict) can "
            "be measured at smaller scale via `--mode n8n` (API costs). The "
            "threshold rule is v1: no tuning was performed against this test "
            "set, so these numbers are an honest baseline, not a cherry-pick.",
        ]
    lines += [
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=os.path.join(BASE_DIR, "data", "testset", "manifest.json"))
    parser.add_argument("--mode", choices=["import", "http", "n8n"], default="import")
    parser.add_argument("--base-url", default=None,
                        help="Parser URL (mode http) or n8n URL (mode n8n). "
                             "Defaults: http://localhost:8000 / http://localhost:5679.")
    parser.add_argument("--n8n-path", default="/webhook/phishing-analysis")
    parser.add_argument("--workers", type=int, default=None,
                        help="Concurrency (default: 8 local, 1 for n8n to avoid "
                             "API rate limits; --delay paces requests).")
    parser.add_argument("--delay", type=float, default=None,
                        help="Min seconds between n8n webhook calls (rate-limit "
                             "pacing; default 12 for n8n, 0 otherwise). "
                             "Each sample costs ~3-5k Groq tokens; the on_demand "
                             "tier for llama-3.3-70b-versatile allows only a few "
                             "per minute - keep --delay >= 10 to avoid 429s.")
    parser.add_argument("--limit", type=int, default=0, help="Cap #samples (0 = all).")
    parser.add_argument("--threshold", type=int, default=None, help="Override flag threshold.")
    parser.add_argument("--sweep", action="store_true", help="Print a precision/recall tradeoff table across thresholds.")
    parser.add_argument("--top-errors", type=int, default=10)
    parser.add_argument("--out-json", default=os.path.join(BASE_DIR, "results", "results.json"))
    parser.add_argument("--out-report", default=os.path.join(BASE_DIR, "results", "report.md"))
    args = parser.parse_args()

    cfg = scorer.load_config()
    if args.threshold is not None:
        cfg["threshold"] = args.threshold
    if args.base_url is None:
        args.base_url = "http://localhost:5679" if args.mode == "n8n" else "http://localhost:8000"
    if args.workers is None:
        args.workers = 1 if args.mode == "n8n" else 8
    if args.delay is None:
        args.delay = 12.0 if args.mode == "n8n" else 0.0

    # ---- load manifest -----------------------------------------------------
    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        raise SystemExit(
            f"Manifest not found: {manifest_path}\n\n"
            "Build one first: python evaluation/build_testset.py"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    samples = manifest["samples"]
    if args.limit:
        samples = samples[: args.limit]
    manifest_dir = manifest_path.parent

    # ---- analyze -----------------------------------------------------------
    print(f"Analyzing {len(samples)} samples (mode={args.mode}) ...")
    predictions: list[dict] = []
    errors: list[dict] = []

    def run(s: dict) -> dict:
        """Analyze one sample; returns a prediction or an error record."""
        path = manifest_dir / s["path"]
        if args.mode == "n8n" and args.delay:
            _pace(args.delay)
        res = analyze_sample(str(path), args.mode, args.base_url, args.n8n_path)
        if not res["ok"]:
            return {"error": True, "id": s["id"], "label": s["label"],
                    "detail": res["error"]}
        if args.mode == "n8n":
            pred = n8n_prediction(res["parsed"], cfg)
        else:
            score = scorer.score_email(res["parsed"], cfg)
            pred = {
                "pred": score["flagged"],
                "risk": score["risk_score"],
                "reasons": score["reasons"],
                "signal_counts": score["signal_counts"],
            }
        return {
            "error": False,
            "id": s["id"],
            "label": s["label"],
            "pred": pred["pred"],
            "risk": pred["risk"],
            "reasons": pred["reasons"],
            "signal_counts": pred["signal_counts"],
        }

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(run, samples))

    predictions = [r for r in results if not r["error"]]
    errors = [{"id": r["id"], "label": r["label"], "error": r["detail"]}
              for r in results if r["error"]]

    if not predictions:
        raise SystemExit("No samples analyzed successfully - aborting.")

    for e in errors:
        print(f"  ! {e['id']} failed to parse: {e['error']}")

    # ---- metrics -----------------------------------------------------------
    counts = confusion_counts(predictions)
    metrics = compute_metrics(counts)

    # Threshold sweep is cheap (recomputed from stored risks, no re-analysis)
    # and is always stored in results + report; --sweep only prints it.
    sweep = []
    for t in (30, 40, 45, 50, 55, 60, 70, 80):
        c = confusion_counts([{**p, "pred": p["risk"] >= t} for p in predictions])
        m = compute_metrics(c)
        sweep.append({
            "threshold": t,
            "precision": m["precision"],
            "recall": m["recall"],
            "f1": m["f1"],
            "fp": c["FP"],
            "fn": c["FN"],
        })
    if args.sweep:
        print()
        print("PRECISION/RECALL TRADEOFF (recomputed from stored risks, no re-analysis)")
        print(f"  {'threshold':>9} | {'precision':>9} | {'recall':>6} | {'F1':>5} | {'FP':>4} | {'FN':>4}")
        print("  " + "-" * 58)
        for s in sweep:
            print(f"  {s['threshold']:>9} | {pct(s['precision']):>9} | {pct(s['recall']):>6} | "
                  f"{s['f1']:>5.3f} | {s['fp']:>4} | {s['fn']:>4}")
        print()

    rule_stats: dict[str, dict] = {}
    for p in predictions:
        for r in p["reasons"]:
            st = rule_stats.setdefault(
                r["rule"], {"phishing": 0, "legit": 0, "total": 0, "precision": 0.0}
            )
            st["total"] += 1
            st["phishing" if p["label"] == "phishing" else "legit"] += 1
    for st in rule_stats.values():
        st["precision"] = safe_div(st["phishing"], st["total"])

    n_phishing = sum(1 for p in predictions if p["label"] == "phishing")
    n_legit = len(predictions) - n_phishing

    meta = {
        "manifest": str(manifest_path),
        "mode": args.mode,
        "base_url": args.base_url,
        "n_phishing": n_phishing,
        "n_legit": n_legit,
        "n_total": len(predictions),
        "top_errors": args.top_errors,
        "errors": errors,
        "sources": manifest.get("sources", []),
        "sweep": sweep,
    }

    # ---- console summary ---------------------------------------------------
    print()
    print("=" * 62)
    print("SUMMARY - PhishScope threshold-rule evaluation")
    print("=" * 62)
    print(f"  samples analyzed : {len(predictions)}  (phishing={n_phishing}, legit={n_legit})")
    if args.mode == "n8n":
        print("  analysis rule    : PRODUCTION n8n workflow (AI verdict + risk score)")
        n_retries = sum(
            (p["signal_counts"].get("retries") or 0) for p in predictions)
        if n_retries:
            print(f"  webhook retries  : {n_retries} (Groq rate-limit backoff)")
    else:
        print(f"  threshold rule   : {cfg['name']} (threshold={cfg['threshold']})")
    print(f"  TP={counts['TP']}  FP={counts['FP']}  FN={counts['FN']}  TN={counts['TN']}")
    print("-" * 62)
    print(f"  Precision        : {pct(metrics['precision'])}")
    print(f"  Recall           : {pct(metrics['recall'])}   <- headline SOC metric")
    print(f"  F1               : {metrics['f1']:.3f}")
    print(f"  Specificity      : {pct(metrics['specificity'])}")
    print(f"  Accuracy         : {pct(metrics['accuracy'])}")
    print("=" * 62)
    if errors:
        print(f"  ({len(errors)} samples could not be parsed - see results JSON)")

    # ---- write outputs -----------------------------------------------------
    os.makedirs(os.path.dirname(os.path.abspath(args.out_json)), exist_ok=True)
    results = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": meta,
        "config": cfg,
        "metrics": metrics,
        "confusion": counts,
        "sweep": sweep,
        "rule_stats": {k: v for k, v in sorted(
            rule_stats.items(), key=lambda kv: -kv[1]["total"])},
        "predictions": predictions,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, default=str)

    report = build_report(metrics, counts, predictions, rule_stats, cfg, meta)
    os.makedirs(os.path.dirname(os.path.abspath(args.out_report)), exist_ok=True)
    with open(args.out_report, "w", encoding="utf-8") as fh:
        fh.write(report)

    print(f"\nResults JSON : {args.out_json}")
    print(f"Report MD    : {args.out_report}")


if __name__ == "__main__":
    main()
