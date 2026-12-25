"""SQLite database helper, schema initializer, and demo data seeder."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
DEFAULT_DB_PATH = BASE_DIR / "database" / "early_warning.db"
SAMPLE_DOMAINS_PATH = BASE_DIR / "data" / "sample_domains.json"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db_path() -> str:
    """Resolve the active SQLite database path from environment or default."""
    env_path = os.environ.get("DB_PATH")
    if env_path:
        path = Path(env_path)
        if not path.is_absolute():
            path = BASE_DIR / path
        path.parent.mkdir(parents=True, exist_ok=True)
        return str(path)
    DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return str(DEFAULT_DB_PATH)


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with Row factory and foreign keys."""
    target = db_path or get_db_path()
    conn = sqlite3.connect(target, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str | None = None, seed: bool = True) -> None:
    """Initialize schema and optionally seed default banks, accounts, and demo data."""
    target = db_path or get_db_path()
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with get_connection(target) as conn:
        conn.executescript(schema_sql)
        if seed:
            _seed_users(conn)
            _seed_banks_and_domains(conn)
            _seed_sample_alerts(conn)
        conn.commit()


def _seed_users(conn: sqlite3.Connection) -> None:
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        return

    now = utc_now_iso()
    default_users = [
        (
            os.environ.get("INITIAL_ADMIN_USER", "admin"),
            "Priya Sharma (SOC Lead)",
            os.environ.get("INITIAL_ADMIN_EMAIL", "admin-soc@banksec.local"),
            generate_password_hash(os.environ.get("INITIAL_ADMIN_PASSWORD", "Admin@BankSec2026!")),
            "admin",
        ),
        (
            os.environ.get("INITIAL_ANALYST_USER", "analyst"),
            "Rohan Verma (Fraud Analyst)",
            "analyst@banksec.local",
            generate_password_hash(os.environ.get("INITIAL_ANALYST_PASSWORD", "Analyst@BankSec2026!")),
            "analyst",
        ),
        (
            os.environ.get("INITIAL_VIEWER_USER", "viewer"),
            "Ananya Iyer (Security Auditor)",
            "auditor@banksec.local",
            generate_password_hash(os.environ.get("INITIAL_VIEWER_PASSWORD", "Viewer@BankSec2026!")),
            "viewer",
        ),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO users (username, full_name, email, password_hash, role, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [(u, n, e, h, r, now) for (u, n, e, h, r) in default_users],
    )


def _seed_banks_and_domains(conn: sqlite3.Connection) -> None:
    count = conn.execute("SELECT COUNT(*) FROM banks").fetchone()[0]
    if count > 0:
        return

    now = utc_now_iso()
    banks = [
        (
            "SBI",
            "SBI",
            "India",
            "State Bank of India (illustrative demo domains)",
            "soc-demo-sbi@banksec.local",
            [
                ("sbi.co.in", 1, "Primary official SBI domain (demo list)"),
                ("onlinesbi.sbi", 1, "SBI internet banking portal (demo list)"),
                ("retail.onlinesbi.sbi", 0, "SBI retail banking portal"),
            ],
        ),
        (
            "HDFC Bank",
            "HDFC",
            "India",
            "HDFC Bank Ltd. (illustrative demo domains)",
            "soc-demo-hdfc@banksec.local",
            [
                ("hdfcbank.com", 1, "Primary official HDFC Bank domain (demo list)"),
                ("netbanking.hdfcbank.com", 0, "HDFC netbanking portal"),
            ],
        ),
        (
            "ICICI Bank",
            "ICICI",
            "India",
            "ICICI Bank Ltd. (illustrative demo domains)",
            "soc-demo-icici@banksec.local",
            [
                ("icicibank.com", 1, "Primary official ICICI Bank domain (demo list)"),
                ("infinity.icicibank.com", 0, "ICICI corporate/retail portal"),
            ],
        ),
        (
            "Axis Bank",
            "AXIS",
            "India",
            "Axis Bank Ltd. (illustrative demo domains)",
            "soc-demo-axis@banksec.local",
            [
                ("axisbank.com", 1, "Primary official Axis Bank domain (demo list)"),
                ("omni.axisbank.co.in", 0, "Axis Bank digital banking domain"),
            ],
        ),
    ]

    for name, short_code, country, note, sec_email, domains in banks:
        cur = conn.execute(
            """
            INSERT INTO banks (name, short_code, country, website_note, security_email, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (name, short_code, country, note, sec_email, now, now),
        )
        bank_id = cur.lastrowid
        for domain, is_primary, d_note in domains:
            conn.execute(
                """
                INSERT INTO official_domains (bank_id, domain, is_primary, verified, notes, created_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?, ?)
                """,
                (bank_id, domain.lower(), is_primary, d_note, now, now),
            )


def get_active_banks_map(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return active banks along with their verified official domains."""
    bank_rows = conn.execute(
        "SELECT id, name, short_code, country, security_email FROM banks WHERE is_active = 1 ORDER BY name"
    ).fetchall()
    domain_rows = conn.execute(
        "SELECT id, bank_id, domain, is_primary FROM official_domains WHERE verified = 1 ORDER BY is_primary DESC, domain ASC"
    ).fetchall()

    domains_by_bank: dict[int, list[str]] = {}
    for row in domain_rows:
        domains_by_bank.setdefault(row["bank_id"], []).append(row["domain"])

    result = []
    for bank in bank_rows:
        result.append(
            {
                "id": bank["id"],
                "name": bank["name"],
                "short_code": bank["short_code"],
                "country": bank["country"],
                "security_email": bank["security_email"],
                "official_domains": domains_by_bank.get(bank["id"], []),
            }
        )
    return result


def get_default_fraud_workflow_steps() -> list[tuple[str, str]]:
    """Standard advisory fraud-prevention workflow steps for bank teams."""
    return [
        ("notify_customers", "Notify potentially affected customers via verified bank channels"),
        ("account_security", "Recommend/apply account security measures (password/MFA reset)"),
        ("transaction_review", "Review potentially suspicious transactions in authorized core system"),
        ("restrict_transactions", "Request temporary transaction restriction (requires bank authorization)"),
        ("domain_takedown", "Initiate registrar abuse report / domain takedown procedure"),
    ]


def _seed_sample_alerts(conn: sqlite3.Connection) -> None:
    """Seed realistic demonstration alerts using safe .test / .example domains."""
    count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    if count > 0:
        return

    from backend.detection import analyze_domain

    banks = get_active_banks_map(conn)
    base_time = datetime.now(timezone.utc).replace(microsecond=0)

    seed_items = [
        {
            "domain": "onlinesbi-secure-login.test",
            "hours_ago": 1,
            "source": "Browser Extension",
            "status": "New",
            "hits": 4,
            "notif_req": 1,
            "notif_status": "Pending Review",
            "notif_channel": "Verified SMS / Email Advisory",
            "notif_notes": "Awaiting SOC lead approval before sending general phishing awareness advisory.",
            "note": "Repeated hostname sightings reported by extension. Domain uses hyphenated brand impersonation.",
        },
        {
            "domain": "hdfcbank-verify-account.test",
            "hours_ago": 3,
            "source": "Browser Extension",
            "status": "Under Investigation",
            "hits": 2,
            "notif_req": 1,
            "notif_status": "Scheduled",
            "notif_channel": "Official Mobile App Push Notice",
            "notif_notes": "Drafting awareness advisory referencing official hdfcbank.com URL.",
            "note": "Opened investigation ticket. Preparing registrar abuse report draft.",
        },
        {
            "domain": "icicibank.secure-alert-center.test",
            "hours_ago": 7,
            "source": "Certificate Transparency (Demo)",
            "status": "Customer Contacted",
            "hits": 5,
            "notif_req": 1,
            "notif_status": "Contacted",
            "notif_channel": "Verified Bank Email & SMS",
            "notif_notes": "General awareness alert issued through authorized bank channel. No specific visitor identified by extension.",
            "note": "Brand token placed in subdomain under unrelated parent domain.",
        },
        {
            "domain": "sb1-kyc-update.example",
            "hours_ago": 14,
            "source": "Sample Dataset (CT-style demo)",
            "status": "Under Investigation",
            "hits": 1,
            "notif_req": 1,
            "notif_status": "Pending Review",
            "notif_channel": "",
            "notif_notes": "",
            "note": "Homoglyph substitution (1 for i) combined with KYC update lure keyword.",
        },
        {
            "domain": "axisbank-otp-confirm.test",
            "hours_ago": 22,
            "source": "Browser Extension",
            "status": "Resolved",
            "hits": 3,
            "notif_req": 1,
            "notif_status": "Closed",
            "notif_channel": "Verified SMS Advisory",
            "notif_notes": "Advisory closed after domain sinkhole/takedown verification in demo workflow.",
            "note": "Takedown report submitted via authorized anti-phishing workflow.",
        },
        {
            "domain": "sbi-rewards-portal.example",
            "hours_ago": 28,
            "source": "Browser Extension",
            "status": "New",
            "hits": 1,
            "notif_req": 0,
            "notif_status": "Not Required",
            "notif_channel": "",
            "notif_notes": "",
            "note": "Medium-risk heuristic hit; awaiting analyst review.",
        },
        {
            "domain": "axis-card-info.test",
            "hours_ago": 36,
            "source": "Sample Dataset (CT-style demo)",
            "status": "False Positive",
            "hits": 1,
            "notif_req": 0,
            "notif_status": "Not Required",
            "notif_channel": "",
            "notif_notes": "",
            "note": "Reviewed in demo exercise and marked False Positive (similarity does not prove phishing).",
        },
    ]

    for item in seed_items:
        analysis = analyze_domain(item["domain"], banks)
        detected = (base_time - timedelta(hours=item["hours_ago"])).isoformat()
        last_seen = (base_time - timedelta(minutes=max(5, item["hours_ago"] * 12))).isoformat()
        evidence_json = json.dumps(analysis["evidence"])

        cur = conn.execute(
            """
            INSERT INTO alerts (
                domain, target_bank, matched_official_domain, similarity_score,
                risk_score, risk_level, reason, evidence_json, source, status,
                hit_count, customer_notification_required, customer_notification_status,
                customer_notification_channel, customer_notification_notes,
                email_alert_sent, email_alert_status, rdap_json,
                detected_at, last_seen_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'Disabled (Demo Seed)', '{}', ?, ?, ?)
            """,
            (
                analysis["domain"],
                analysis["bank"],
                analysis["matched_official_domain"],
                analysis["similarity_score"],
                analysis["risk_score"],
                analysis["risk_level"],
                analysis["reason"],
                evidence_json,
                item["source"],
                item["status"],
                item["hits"],
                item["notif_req"],
                item["notif_status"],
                item["notif_channel"],
                item["notif_notes"],
                detected,
                last_seen,
                last_seen,
            ),
        )
        alert_id = cur.lastrowid

        conn.execute(
            "INSERT INTO alert_events (alert_id, source, event_note, recorded_at) VALUES (?, ?, ?, ?)",
            (alert_id, item["source"], "Initial suspicious domain detection (demo seed).", detected),
        )
        conn.execute(
            """
            INSERT INTO investigation_notes (alert_id, author_id, author_name, note, created_at)
            VALUES (?, NULL, 'System Demo Seeder', ?, ?)
            """,
            (alert_id, item["note"], last_seen),
        )
        for action_type, action_label in get_default_fraud_workflow_steps():
            step_status = "Pending"
            if item["status"] == "Resolved":
                step_status = "Completed"
            elif item["status"] == "Customer Contacted" and action_type == "notify_customers":
                step_status = "Completed"
            elif item["status"] == "False Positive":
                step_status = "Not Applicable"
            conn.execute(
                """
                INSERT INTO fraud_workflow_actions
                    (alert_id, action_type, action_label, status, remarks, updated_by, updated_at)
                VALUES (?, ?, ?, ?, '', 'System Demo Seeder', ?)
                """,
                (alert_id, action_type, action_label, step_status, last_seen),
            )

    conn.execute(
        """
        INSERT INTO audit_logs (user_id, username, action, target, details, created_at)
        VALUES (NULL, 'system', 'DATABASE_INIT', 'early_warning.db', 'Seeded initial banks, users, and safe demo alerts.', ?)
        """,
        (base_time.isoformat(),),
    )
