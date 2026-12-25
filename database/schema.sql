-- Early Warning System for Lookalike Bank Domains
-- SQLite Database Schema (Academic Prototype)

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS banks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    short_code TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT 'India',
    website_note TEXT DEFAULT '',
    security_email TEXT DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS official_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bank_id INTEGER NOT NULL,
    domain TEXT NOT NULL UNIQUE,
    is_primary INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 1,
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (bank_id) REFERENCES banks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS collected_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'Low',
    suspected_bank TEXT DEFAULT 'Unknown',
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    evidence_json TEXT DEFAULT '[]',
    rdap_json TEXT DEFAULT '{}',
    promoted_alert_id INTEGER,
    FOREIGN KEY (promoted_alert_id) REFERENCES alerts(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL UNIQUE,
    target_bank TEXT NOT NULL,
    matched_official_domain TEXT DEFAULT '',
    similarity_score REAL NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('Low', 'Medium', 'High')),
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT 'Browser Extension',
    status TEXT NOT NULL DEFAULT 'New'
        CHECK (status IN ('New', 'Under Investigation', 'Customer Contacted', 'Resolved', 'False Positive')),
    hit_count INTEGER NOT NULL DEFAULT 1,
    customer_notification_required INTEGER NOT NULL DEFAULT 0,
    customer_notification_status TEXT NOT NULL DEFAULT 'Not Required'
        CHECK (customer_notification_status IN ('Not Required', 'Pending Review', 'Scheduled', 'Contacted', 'Closed')),
    customer_notification_channel TEXT DEFAULT '',
    customer_notification_notes TEXT DEFAULT '',
    email_alert_sent INTEGER NOT NULL DEFAULT 0,
    email_alert_status TEXT NOT NULL DEFAULT 'Disabled',
    rdap_json TEXT DEFAULT '{}',
    detected_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    source TEXT NOT NULL,
    event_note TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    author_id INTEGER,
    author_name TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS fraud_workflow_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    action_type TEXT NOT NULL,
    action_label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending'
        CHECK (status IN ('Pending', 'In Progress', 'Completed', 'Not Applicable')),
    remarks TEXT DEFAULT '',
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT DEFAULT '',
    details TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_official_domains_bank ON official_domains(bank_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_risk_level ON alerts(risk_level);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_events_alert ON alert_events(alert_id);
CREATE INDEX IF NOT EXISTS idx_notes_alert ON investigation_notes(alert_id);
CREATE INDEX IF NOT EXISTS idx_collected_observed ON collected_domains(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
