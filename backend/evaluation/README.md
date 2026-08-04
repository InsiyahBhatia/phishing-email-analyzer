# PhishScope Evaluation Harness

A reproducible way to measure how well PhishScope's email parser + a
documented threshold rule distinguishes **phishing** from **legitimate** email
— with real precision / recall / F1 numbers you can defend in an interview.

```
evaluation/
├── README.md            ← this document (methodology)
├── requirements.txt     ← kagglehub (only download step needs it)
├── config.json          ← the threshold rule: weights, lists, threshold
├── datasets.py          ← Kaggle + mbox downloads, CSV reading, .eml reconstruction
├── download_datasets.py ← CLI: fetch corpora (Kaggle CSVs and/or raw mbox)
├── build_testset.py     ← CLI: build a balanced labeled .eml test set
├── make_synthetic.py    ← CLI: synthetic smoke-test samples (no downloads)
├── scorer.py            ← the documented threshold rule over parser JSON
├── evaluate.py          ← CLI: run analysis, compute metrics, write report
└── data/                ← generated artifacts (raw, testset, synthetic)
└── results/             ← generated metrics JSON + markdown report
```

---

## 1. The thing being measured

PhishScope's `/parse-email` endpoint returns **evidence, not a verdict**:
SPF/DKIM/DMARC results, extracted IOCs (URLs, domains, IPs, emails, hashes,
attachment names), and headers. The production n8n pipeline adds
VirusTotal/OTX enrichment + an LLM verdict — expensive to run at scale.

This harness therefore defines an explicit **threshold rule** (the part your
interview prep called out) and evaluates **parser + rule**. The rule mirrors
how the pipeline derives a risk score but runs offline, deterministically and
free. See "Extending to the full AI pipeline" below.

## 2. Data sources

| Corpus | Kaggle dataset | Content | Size |
|---|---|---|---|
| Phishing + legitimate | `rohansood98/phishing-email-dataset-nazario-5-and-trec07` | `Nazario_5.csv`: ~1,565 phishing (label 1, Nazario corpus) + ~1,500 legit (label 0, Enron-era mail). Columns: sender, receiver, date, subject, body, label, urls | ~28 MB |
| Large legitimate (optional) | `wcukierski/enron-email-dataset` | `emails.csv`: 500k+ raw Enron messages | ~1.4 GB |
| **Raw Nazario mbox (strict — recommended)** | `diegoocampoh/MachineLearningPhishing` — mirrors the original `phishing3.mbox` from `monkey.org/~jose/phishing` (recovered via Wayback Machine) | **2,279 raw phishing `.eml`** (54% contain URLs) + **4,279 legit Enron `.eml`**, real headers preserved | ~33 MB |

**Reconstruction caveat.** Kaggle snapshots store message *text*, not raw
message bytes, so the harness rebuilds minimal `.eml` files from the CSV
content. Original SPF/DKIM/DMARC headers are *not* present — the scorer
treats absent auth data as a very weak signal (weight 4) and the report flags
this limitation. For a strict auth-header test, drop raw `.eml` files into a
manifest in the same format (see `data/testset/manifest.json`) and re-run.

**URL stripping (measured — read this).** In `Nazario_5.csv` the dataset
creator removed the URLs from the *phishing* bodies (the `urls` column holds
only a count, `0`/`1`). We measured that ~87% of phishing rows contain no URL
text at all, while the Enron (legit) rows kept their URLs. Consequences:

- URL-based signals (`url_raw_ip`, `url_shortener`, `url_suspicious_tld`)
  are **under-testable on the phishing side** of this snapshot — recall here
  reflects text + identity signals only.
- The `url_nonhttps` signal fires mostly on *legit* samples (old `http://`
  links in 2001 Enron mail) — an expected era artifact, not a bug.
- **Use the raw mbox corpus instead** (`download_datasets.py --raw-corpus`):
  it preserves the original URLs (54% of phishing bodies contain them) and
  the real headers, so all signals are exercised. This is the recommended
  source for the numbers you report.

**Noise filtering (documented data cleaning).** Empty/tiny bodies and Nazario
folder-metadata artifacts (e.g. the `MAILER-DAEMON@monkey.org` "FOLDER
INTERNAL DATA" rows) are removed. `email_text.csv` (TREC07 spam/ham) is not
used by default because spam-vs-ham is a different task than
phishing-vs-legit.

## 3. The threshold rule (documented methodology)

Scored per email from `config.json`:

```
risk = min(100, sum of weights of every signal that fired)
flagged = risk >= threshold      # threshold = 50
```

| Signal | Weight | Rationale |
|---|---:|---|
| `attachment_executable` | 45 | `.exe/.scr/.bat/.vbs/.js/...` payload is a near-certain indicator |
| `url_raw_ip` | 40 | link to a raw IP host bypasses reputation/domain filters |
| `html_credential_form` | 30 | HTML form asking for password/credit-card data = credential harvest |
| `attachment_double_ext` | 30 | masked extension (`invoice.exe.pdf`) is a classic evasion trick |
| `auth_fail_explicit` | 25 | SPF/DKIM/DMARC explicitly failing is strong (per failed check) |
| `credential_request` | 25 | asking for passwords/CVV/SSN is abnormal for legit mail |
| `url_shortener` | 20 | shorteners obscure the real destination |
| `url_suspicious_tld` | 20 | `.tk/.ml/.ga/.xyz/...` cheap TLDs dominate phishing infra |
| `brand_impersonation` | 20 | brand named but sender not on the brand's official domain |
| `reply_to_domain_mismatch` | 20 | replies routed to a different domain (credential funnel) |
| `urgency_language` | 15 | "urgent / suspended / verify immediately" pressure tactics |
| `auth_softfail` | 12 | SOFTFAIL/NEUTRAL auth results (weak fail) |
| `return_path_domain_mismatch` | 10 | Return-Path differs from From |
| `attachment_archive` | 10 | `.zip/.rar` used to smuggle payloads past scanners |
| `url_nonhttps` | 8 | plain http, especially in a security/login context |
| `auth_absent` | 4 | no auth data (legacy email / reconstruction artifact) — weak |

Every weight and lookup list (shorteners, TLDs, extensions, urgency and
credential phrases, brand→official-domain map) lives in `config.json` and is
echoed into the report, so the rule is fully auditable and tunable. **Tuning
the rule or threshold changes the numbers — always re-run and re-report.**

## 4. Metrics (definitions)

| Metric | Formula | Meaning |
|---|---|---|
| True Positive | — | phishing correctly flagged |
| False Positive | — | legitimate email flagged as phishing |
| False Negative | — | phishing missed ← the expensive one |
| True Negative | — | legitimate correctly passed |
| Precision | TP / (TP + FP) | of everything flagged, how much was real phishing |
| Recall | TP / (TP + FN) | of all real phishing, how much we caught |
| F1 | 2·P·R / (P + R) | harmonic mean — single summary number |
| Specificity | TN / (TN + FP) | how well we pass legitimate mail |
| Accuracy | (TP+TN) / N | overall correctness (misleading on imbalanced sets) |
| Balanced accuracy | (Recall + Specificity) / 2 | class-average accuracy |

**SOC priority: recall > precision.** A missed phishing email (FN) can become
a breach; a false alarm (FP) costs an analyst a few minutes. If you must
trade, optimize recall — then tune the threshold to bring precision back up
for your environment's noise tolerance.

## 5. Running it

```bash
cd backend

# 0. (one-time) install the download helper — you already have kagglehub
pip install -r evaluation/requirements.txt

# 1. Download the Nazario+Enron combined corpus from Kaggle
python evaluation/download_datasets.py            # ~28 MB
# python evaluation/download_datasets.py --enron  # optional +1.4 GB legit corpus

# 2. Build a balanced test set (reproducible via --seed)
python evaluation/build_testset.py --n-phishing 300 --n-legit 300

# 3. Run the evaluation
python evaluation/evaluate.py --manifest evaluation/data/testset/manifest.json
```

**Strict end-to-end with raw .eml files (real headers + URLs)** — one
command, no git needed:

```bash
python evaluation/download_datasets.py --raw-corpus   # ~33 MB, splits to .eml
python evaluation/build_testset.py --source nazario-mbox \
  --n-phishing 300 --n-legit 300 --out-dir evaluation/data/rawtest
python evaluation/evaluate.py --manifest evaluation/data/rawtest/manifest.json
```

Or point the same tools at *any* directories of raw `.eml` files:

```bash
python evaluation/build_testset.py \
  --raw-phishing-dir path/to/phishing-emls \
  --raw-legit-dir path/to/legit-emls \
  --n-phishing 300 --n-legit 300 \
  --out-dir evaluation/data/rawtest
```

The manifest is just a list of paths + labels, so no special format is
required. Provenance note: the mirror repo carries no explicit license; it
is fine for internal/benchmark use — cite the corpus as "Nazario phishing
corpus (monkey.org, via Wayback Machine)".

Smoke test without any download (great for CI or a demo):

```bash
python evaluation/make_synthetic.py
python evaluation/evaluate.py --manifest evaluation/data/synthetic/manifest.json
```

End-to-end through the live API instead of in-process:

```bash
uvicorn main:app --port 8000 &     # start the real parser
python evaluation/evaluate.py --mode http --manifest evaluation/data/testset/manifest.json
```

Run the same test set through the **real production n8n workflow** (uses
live VirusTotal/OTX/AbuseIPDB/Groq quota — keep it small):

```bash
python evaluation/evaluate.py --mode n8n \
  --manifest evaluation/data/testset/manifest.json --limit 20
```

Outputs: a console summary, `results/results.json` (every prediction + all
metrics), and `results/report.md` (metrics, confusion matrix, per-signal
breakdown, top false positives/negatives, methodology recap).

## 6. Interpreting the numbers honestly

- **Reconstruction caveat:** with the Kaggle CSV source, auth signals are
  under-tested and recall leans on content signals. State this when
  presenting — or use the raw mbox source (`--raw-corpus`), which preserves
  real headers and URLs.
- **URL stripping:** the Kaggle snapshot removed URLs from phishing bodies
  (~87%), so URL-based signals were under-testable on that source. The raw
  mbox source fixes this (54% of phishing bodies contain URLs).
- **Corpus age:** Nazario is ~2005–2015 phishing, Enron is 1999–2002 mail —
  techniques and legitimate-mail norms have shifted. Numbers are a floor for
  today's threat landscape, not a ceiling.
- **Label noise:** public corpora contain mislabeled/borderline rows. Expect
  a few unavoidable "errors" and be ready to discuss them.
- **Known FP traps the rule surfaces:** benign emails that mention brands
  ("update your Microsoft Office"), `Reply-To` aliases used by legitimate
  mailers, and plain-http links in older mail. Also: some brand keys are
  common English words (`wise`, `apple`, `ups`, `steam`) and will match
  ordinary prose — a documented tuning hotspot. These appear in the
  per-signal table as signals with low precision-of-signal — good interview
  material.

## 7. n8n-native evaluation (Evaluation Trigger + quality scoring)

The cleanest way to measure the *real* pipeline: an **n8n evaluation workflow**
that runs each labeled sample through the **production webhook** (parser →
VirusTotal/OTX/AbuseIPDB/WHOIS → Groq LLM → risk score) and scores the
result against expected values — no separate harness, no pipeline duplication.

Workflow: `workflows/PhishScope Evaluation Workflow.json` (import in n8n):

```
Evaluation Trigger → Decode Email (base64→binary)
                 → Analyze via Production Webhook (POST /webhook/phishing-analysis)
                 → Score Row (rule-based: verdict_match, binary_match,
                              risk_abs_deviation, risk_squared_error, pass)
```

**Test dataset columns** (n8n Test dataset panel → New → Import CSV/JSON):

| Column | Meaning |
|---|---|
| `eml_b64` | base64 of the raw `.eml` file (pipeline input) |
| `expected_verdict` | Malicious / Suspicious / Safe |
| `expected_severity` | Critical / High / Medium / Low |
| `expected_risk_score` | 0–100 |

Build the dataset from the labeled `.eml` test set:

```bash
python evaluation/make_n8n_dataset.py --rows 20            # 10 phishing + 10 legit
python evaluation/make_n8n_dataset.py --manifest evaluation/data/synthetic/manifest.json --rows 8
```

Expected-value defaults (documented, not tuned): phishing → Malicious/High/85;
legit → Safe/Low/10. Override in the script if you have real ground-truth risk.

**Run it:** import the workflow, attach the dataset, click **Evaluate**, open the
run. Metrics per row: `verdict_match` (accuracy), `binary_match` (the SOC
triage metric: threat vs safe), `risk_abs_deviation` / `risk_squared_error`
(MSE contribution — average it over rows for the dataset MSE).

**LLM-as-a-judge (optional):** add an AI Agent node after `Score Row` (same
Groq credential as production) with a prompt like: *"Score the ai_summary
against expected_verdict/expected_risk_score on clarity, accuracy and
completeness (1–10). Return JSON {quality_score, quality_reason}."* Output it
as the final node so each evaluation row carries `quality_score`.

**Cost/latency note:** every evaluation row hits the live enrichment APIs and
Groq — keep datasets at 20–50 rows for routine runs.

**Groq rate limits (measured gotcha):** the production AI Agent uses
`llama-3.3-70b-versatile` on the on_demand tier. Each phishing sample sends
~3–5k tokens to the LLM, so the TPM budget allows only a few requests per
minute. Bursting concurrent calls (or running the harness without pacing)
yields `429 The service is receiving too many requests from you` errors in
the AI Agent node — transient (~60s window), not a pipeline fault. Mitigate:

- `evaluate.py --mode n8n` paces by default (`--delay 12`, serial workers);
  lower/raise `--delay` per your tier's TPM limit.
- For heavier runs, switch the AI Agent's Groq model to
  `llama-3.1-8b-instant` (much higher rate limits, faster, cheaper) or
  upgrade the Groq key to a higher service tier.
- The n8n evaluation workflow hits the same limits — size datasets and run
  evaluations at whatever cadence keeps the AI Agent node green.

**Side effects:** each row runs the *real* production pipeline — it writes an
`investigations` row and fires the **Slack alert whenever risk ≥ 70**. The
eval request carries header `X-PhishScope-Eval: 1`; if you don't want test
alert spam, add a guard in the production workflow's `Risk >= 70?` branch
(e.g. skip Slack when that header is present).

## 8. Comparing baselines

Three ways to measure, in increasing fidelity (and cost):

1. `--mode import` — offline threshold rule on parser output (free, deterministic).
2. `--mode http` — same rule, but through the live FastAPI parser.
3. `--mode n8n` or the **n8n evaluation workflow** (§7) — the production
   pipeline (enrichment + LLM). Run a small subset (e.g. 20–50) and compare
   against (1) to quantify the added value — and the cost — of enrichment+LLM.

## 9. Files

| File | Purpose |
|---|---|
| `datasets.py` | kagglehub + raw mbox downloads, CSV parsing, noise filter, `.eml` reconstruction, manifest writer |
| `download_datasets.py` | CLI wrapper: `--enron`, `--raw-corpus` (raw mbox → .eml split) |
| `build_testset.py` | seeded sampling → balanced `.eml` test set + manifest |
| `make_synthetic.py` | hand-crafted phishing/legit `.eml` pairs exercising every rule |
| `scorer.py` | `score_email(parsed_json, config)` → risk score + reasons |
| `evaluate.py` | runs the parser (import or HTTP/n8n), scores, computes metrics, writes report |
| `config.json` | the threshold rule + the n8n mapping rule |
| `make_n8n_dataset.py` | builds an n8n test-dataset CSV (base64 `.eml` + expected values) |
| `workflows/PhishScope Evaluation Workflow.json` | n8n-native evaluation workflow (Evaluation Trigger → production webhook → scoring) |
