-- Schema for the `investigations` table, reverse-engineered from the
-- "Save to Postgres" node's INSERT statement in the n8n workflow.
--
-- Column order matches the $1..$17 positional parameters in that node.

CREATE TABLE IF NOT EXISTS investigations (
    id                SERIAL PRIMARY KEY,

    investigation_id  TEXT NOT NULL UNIQUE,   -- e.g. INV-20260715-299019
    sender_email      TEXT,
    sender_domain     TEXT,
    recipient_email   TEXT,

    subject           TEXT,
    verdict           TEXT,                   -- Safe | Suspicious | Malicious
    severity          TEXT,                   -- Low | Medium | High | Critical
    risk_score        INTEGER,                -- 0-100

    mitre_techniques  JSONB,                  -- [{ id, name }]
    iocs              JSONB,                  -- { urls, domains, ips, emails, attachments }

    ai_summary        TEXT,
    report_path       TEXT,

    threat_intel      JSONB,                  -- [{ source, reputation, detections, confidence, category }]
    timeline          JSONB,                  -- [{ timestamp, event }]

    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    recommendations   JSONB,                  -- [{ action, priority, category }]
    raw_headers       TEXT
);

-- Helpful indexes for the dashboard's filtering/sorting views
CREATE INDEX IF NOT EXISTS idx_investigations_verdict     ON investigations (verdict);
CREATE INDEX IF NOT EXISTS idx_investigations_risk_score  ON investigations (risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_investigations_created_at  ON investigations (created_at DESC);
