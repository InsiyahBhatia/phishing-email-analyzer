"""
datasets.py — data sourcing for the PhishScope evaluation harness.

Downloads the labeled corpora from Kaggle via ``kagglehub``, reads the rows,
filters known noise, and reconstructs ``.eml`` files from CSV message text so
they can be fed through the FastAPI parser end-to-end.

Sources
-------
* ``rohansood98/phishing-email-dataset-nazario-5-and-trec07`` (default)
    - ``Nazario_5.csv``  — combined corpus, columns:
      ``sender, receiver, date, subject, body, label, urls``
      ``label``: 0 = legitimate (Enron-era mail), 1 = phishing (Nazario corpus)
    - ``email_text.csv`` — TREC07 spam/ham (``label, text``). NOT used by
      default: TREC07 labels spam vs ham, which is a different task than
      phishing vs legitimate. Can be wired in later if desired.
* ``wcukierski/enron-email-dataset`` (optional, ~1.4 GB download)
    - ``emails.csv`` — 500k+ raw Enron message texts (``file, message``).

Caveat (documented in README.md)
-------------------------------
These Kaggle snapshots store message *text*, not the original raw message
bytes, so the reconstructed ``.eml`` files are content-preserving but carry no
original SPF/DKIM/DMARC headers. Auth-based signals are therefore reported as
"absent" for reconstructed samples, which the scorer weights very low. For a
strict end-to-end test that exercises real auth headers, feed raw ``.eml``
files (e.g. from the original Nazario corpus mirrors on GitHub) through the
same manifest format.
"""

from __future__ import annotations

import csv
import email.policy
import hashlib
import json
import mailbox
import os
import random
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

NAZARIO_DATASET = "rohansood98/phishing-email-dataset-nazario-5-and-trec07"
ENRON_DATASET = "wcukierski/enron-email-dataset"
NAZARIO_CSV = "Nazario_5.csv"
ENRON_CSV = "emails.csv"

# Raw Nazario corpus recovered via the Wayback Machine (monkey.org/~jose/phishing
# is defunct) and mirrored in diegoocampoh/MachineLearningPhishing. The mbox
# files preserve the original message bytes -> real headers AND the original
# URLs in phishing bodies (unlike the Kaggle CSV snapshot, which strips them).
NAZARIO_MBOX_REPO = "diegoocampoh/MachineLearningPhishing"
NAZARIO_MBOX_PHISHING = "emails-phishing.mbox"
NAZARIO_MBOX_ENRON = "emails-enron.mbox"

# Row content that is clearly corpus packaging noise rather than an email.
_FOLDER_METADATA_MARKERS = (
    "This text is part of the internal format of your mail folder",
    "is not a real message",
)


def download_dataset(dataset_id: str) -> str:
    """Download (or resolve cached) Kaggle dataset, return the directory path."""
    try:
        import kagglehub
    except ImportError:
        raise SystemExit(
            "kagglehub is not installed. Run: pip install kagglehub"
        ) from None

    try:
        return kagglehub.dataset_download(dataset_id)
    except Exception as exc:  # noqa: BLE001 - surface a friendly message
        raise SystemExit(
            f"Failed to download dataset '{dataset_id}': {exc}\n\n"
            "Kaggle requires API credentials in ~/.kaggle/kaggle.json. See\n"
            "https://www.kaggle.com/docs/api#getting-started-installation-&-authentication"
        ) from None


def find_file(directory: str, filename: str) -> str:
    path = os.path.join(directory, filename)
    if os.path.isfile(path):
        return path
    raise SystemExit(
        f"Expected file '{filename}' not found under {directory}. "
        "Re-run download_datasets.py."
    )


def is_noise(body: str) -> bool:
    """True if the message body is corpus packaging noise or empty."""
    stripped = (body or "").strip()
    if len(stripped) < 20:
        return True
    lowered = stripped.lower()
    return any(marker in lowered for marker in _FOLDER_METADATA_MARKERS)


def dedupe_by_body(rows: list[dict]) -> list[dict]:
    """Drop duplicate bodies. Note: dedupe is across labels, so a body that
    appears under both labels keeps whichever row is seen first. With random
    corpus ordering this is effectively unbiased; kept simple on purpose."""
    seen: set[str] = set()
    out = []
    for row in rows:
        key = hashlib.sha256((row["body"] or "").encode("utf-8", "replace")).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def load_nazario_combined(csv_path: str | None = None) -> list[dict]:
    """
    Load Nazario_5.csv rows. Returns list of dicts with keys:
    sender, receiver, date, subject, body, label ('phishing' | 'legit').
    Noise and duplicates are removed.
    """
    if csv_path is None:
        csv_path = find_file(download_dataset(NAZARIO_DATASET), NAZARIO_CSV)

    csv.field_size_limit(2 ** 31 - 1)  # some body fields exceed the 128KB default
    rows: list[dict] = []
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            body = row.get("body") or ""
            if is_noise(body):
                continue
            label_raw = (row.get("label") or "").strip()
            rows.append(
                {
                    "sender": (row.get("sender") or "").strip(),
                    "receiver": (row.get("receiver") or "").strip(),
                    "date": (row.get("date") or "").strip(),
                    "subject": (row.get("subject") or "").strip(),
                    "body": body,
                    "label": "phishing" if label_raw == "1" else "legit",
                }
            )
    return dedupe_by_body(rows)


def load_enron(csv_path: str | None = None, limit: int = 10000) -> list[dict]:
    """Load legitimate rows from the (large) Enron emails.csv, reservoir-sampled."""
    if csv_path is None:
        csv_path = find_file(download_dataset(ENRON_DATASET), ENRON_CSV)

    csv.field_size_limit(2 ** 31 - 1)
    reservoir: list[dict] = []
    rng = random.Random(0)
    seen = 0
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            body = row.get("message") or row.get("text") or row.get("body") or ""
            if is_noise(body):
                continue
            item = {
                "sender": "",
                "receiver": "",
                "date": "",
                "subject": row.get("subject", "").strip(),
                "body": body,
                "label": "legit",
            }
            # Standard reservoir sampling over the (huge) file: keep each row
            # with probability limit/(seen+1), streaming without loading it all.
            if seen < limit:
                reservoir.append(item)
            else:
                j = rng.randrange(seen + 1)
                if j < limit:
                    reservoir[j] = item
            seen += 1
    return reservoir


def _sanitize_header(value: str) -> str:
    """Strip control chars / newlines from header values (corpus data is messy)."""
    value = (value or "").replace("\r", " ").replace("\n", " ").strip()
    return value


def row_to_eml_bytes(row: dict, sample_id: str) -> bytes:
    """Reconstruct a minimal .eml from CSV row data (content-preserving)."""
    msg = EmailMessage()
    msg["From"] = _sanitize_header(row.get("sender")) or f"unknown-{sample_id}@example.net"
    msg["To"] = _sanitize_header(row.get("receiver")) or f"analyst-{sample_id}@example.org"
    msg["Subject"] = _sanitize_header(row.get("subject")) or "(no subject)"
    msg["Date"] = _sanitize_header(row.get("date")) or "Mon, 01 Jan 2024 12:00:00 +0000"
    msg["Message-ID"] = f"<eval-{sample_id}@phishscope.local>"
    msg["X-PhishScope-Eval"] = "reconstructed-csv"
    msg.set_content(row.get("body") or " ")
    return msg.as_bytes(policy=email.policy.default)


def _mbox_body_text(msg) -> str:
    """Best-effort plain+html text of an mbox message (for noise filtering)."""
    text: list[str] = []
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        text.append(payload.decode(charset, errors="replace"))
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                text.append(payload.decode(charset, errors="replace"))
    except Exception:
        pass
    return "\n".join(text)


def fetch_nazario_mbox(out_dir: str) -> dict:
    """
    Download the Nazario phishing + Enron-legit mbox files (real headers, URLs
    intact) and split them into individual .eml files under
    ``out_dir/phishing/`` and ``out_dir/legit/``. Noise and duplicate bodies
    are dropped (documented cleaning). Returns a summary dict.
    """
    raw_base = (
        f"https://raw.githubusercontent.com/{NAZARIO_MBOX_REPO}/master/code/resources/"
    )
    os.makedirs(out_dir, exist_ok=True)
    summary: dict = {}
    for label, fname in (("phishing", NAZARIO_MBOX_PHISHING),
                         ("legit", NAZARIO_MBOX_ENRON)):
        mbox_path = os.path.join(out_dir, fname)
        if not os.path.isfile(mbox_path):
            print(f"  downloading {fname} ...")
            urllib.request.urlretrieve(raw_base + fname, mbox_path)
        label_dir = os.path.join(out_dir, label)
        os.makedirs(label_dir, exist_ok=True)
        seen: set[str] = set()
        n_written = 0
        mbox = mailbox.mbox(mbox_path)
        for msg in mbox:
            if is_noise(_mbox_body_text(msg)):
                continue
            try:
                raw = msg.as_bytes(policy=email.policy.default)
            except Exception:
                continue
            key = hashlib.sha256(raw).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            with open(os.path.join(label_dir, f"{n_written:05d}.eml"), "wb") as fh:
                fh.write(raw)
            n_written += 1
        summary[label] = {"mbox_messages": len(mbox), "eml_written": n_written}
    return summary


def import_raw_eml(phishing_dir: str | None, legit_dir: str | None) -> list[dict]:
    """
    Build manifest samples from directories of raw .eml files.

    This is the path to a *strict* end-to-end test: raw .eml files retain
    their original SPF/DKIM/DMARC headers, so auth-based signals are fully
    exercised (unlike CSV-reconstructed samples).
    """
    samples: list[dict] = []
    for label, directory in (("phishing", phishing_dir), ("legit", legit_dir)):
        if not directory or not os.path.isdir(directory):
            print(f"  (raw {label} dir not found or skipped: {directory})")
            continue
        files = sorted(
            f for f in os.listdir(directory)
            if f.lower().endswith((".eml", ".txt")) and os.path.isfile(os.path.join(directory, f))
        )
        for fname in files:
            stem = os.path.splitext(fname)[0]
            samples.append({
                "id": f"{label}-{stem}",
                "label": label,
                "path": os.path.abspath(os.path.join(directory, fname)),
            })
    if not samples:
        raise SystemExit(
            "No raw .eml files found. Provide --raw-phishing-dir / --raw-legit-dir "
            "pointing at directories of .eml files."
        )
    return samples


def write_manifest(samples: list[dict], manifest_path: str, seed: int, sources: list[dict]) -> None:
    """Write the test-set manifest. Sample paths are relative to manifest dir."""
    manifest_dir = os.path.dirname(os.path.abspath(manifest_path))
    manifest = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": seed,
        "sources": sources,
        "note": "Samples are reconstructed .eml files (CSV message text). "
                "Labels: phishing / legit. Paths are relative to this manifest.",
        "samples": [
            {
                "id": s["id"],
                "label": s["label"],
                "path": os.path.relpath(s["path"], manifest_dir).replace("\\", "/"),
            }
            for s in samples
        ],
    }
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
