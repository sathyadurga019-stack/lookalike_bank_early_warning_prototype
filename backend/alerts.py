"""Alert lifecycle management, investigation helpers, and optional SMTP notifications."""

from __future__ import annotations

import json
import os
import smtplib
from email.message import EmailMessage
from typing import Any

from backend.database import get_default_fraud_workflow_steps, utc_now_iso

VALID_ALERT_STATUSES = (
    "New",
    "Under Investigation",
    "Customer Contacted",
    "Resolved",
    "False Positive",
)

VALID_NOTIFICATION_STATUSES = (
    "Not Required",
    "Pending Review",
    "Scheduled",
    "Contacted",
    "Closed",
)

VALID_WORKFLOW_STATUSES = (
    "Pending",
    "In Progress",
    "Completed",
    "Not Applicable",
)


def send_optional_email_alert(alert: dict[str, Any]) -> tuple[bool, str]:
    """Send an SMTP email notification when explicitly enabled via environment variables."""
    if os.environ.get("SMTP_ENABLED", "false").lower() != "true":
        return False, "Disabled (SMTP_ENABLED=false)"

    host = os.environ.get("SMTP_HOST", "").strip()
    port = int(os.environ.get("SMTP_PORT", "587"))
    username = os.environ.get("SMTP_USERNAME", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    from_email = os.environ.get("SMTP_FROM_EMAIL", username).strip()
    to_email = os.environ.get("ALERT_RECIPIENT_EMAIL", "").strip()
    use_tls = os.environ.get("SMTP_USE_TLS", "true").lower() == "true"

    if not host or not from_email or not to_email:
        return False, "Skipped (incomplete SMTP configuration)"

    msg = EmailMessage()
    msg["Subject"] = f"[{alert['risk_level'].upper()} RISK] Lookalike Bank Domain Alert: {alert['domain']}"
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(
        "\n".join(
            [
                "EARLY WARNING SYSTEM FOR LOOKALIKE BANK DOMAINS",
                "------------------------------------------------",
                f"Suspicious Domain : {alert['domain']}",
                f"Suspected Bank    : {alert['target_bank']}",
                f"Risk Score        : {alert['risk_score']}/100 ({alert['risk_level']})",
                f"Detection Source  : {alert['source']}",
                f"Summary Reason    : {alert['reason']}",
                f"Detected At (UTC) : {alert['detected_at']}",
                "",
                "PRIVACY NOTE: Only the visited hostname was reported by the extension.",
                "This system does NOT identify individual visitors or collect credentials.",
                "A heuristic similarity score is not proof of phishing.",
                "",
                "Please review this alert inside the Bank Cybersecurity Admin Dashboard.",
            ]
        )
    )

    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            if use_tls:
                server.starttls()
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return True, f"Sent to {to_email}"
    except Exception as exc:
        return False, f"Failed ({exc.__class__.__name__})"


def record_or_update_alert(
    conn,
    analysis: dict[str, Any],
    source: str = "Browser Extension",
) -> tuple[dict[str, Any], bool]:
    """Create a new suspicious-domain alert immediately, or update repeat sightings.

    Returns (alert_dict, is_new).
    """
    now = utc_now_iso()
    domain = analysis["domain"]
    existing = conn.execute("SELECT * FROM alerts WHERE domain = ?", (domain,)).fetchone()

    if existing:
        alert_id = existing["id"]
        new_hits = existing["hit_count"] + 1
        conn.execute(
            """
            UPDATE alerts
            SET hit_count = ?,
                last_seen_at = ?,
                updated_at = ?,
                risk_score = ?,
                risk_level = ?,
                target_bank = ?,
                matched_official_domain = ?,
                similarity_score = ?,
                reason = ?,
                evidence_json = ?
            WHERE id = ?
            """,
            (
                new_hits,
                now,
                now,
                analysis["risk_score"],
                analysis["risk_level"],
                analysis["bank"],
                analysis.get("matched_official_domain", ""),
                analysis.get("similarity_score", 0.0),
                analysis["reason"],
                json.dumps(analysis.get("evidence", [])),
                alert_id,
            ),
        )
        conn.execute(
            "INSERT INTO alert_events (alert_id, source, event_note, recorded_at) VALUES (?, ?, ?, ?)",
            (alert_id, source, f"Repeat suspicious domain sighting (#{new_hits}).", now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return serialize_alert(row), False

    notif_required = 1 if analysis["risk_level"] == "High" else 0
    notif_status = "Pending Review" if notif_required else "Not Required"

    cur = conn.execute(
        """
        INSERT INTO alerts (
            domain, target_bank, matched_official_domain, similarity_score,
            risk_score, risk_level, reason, evidence_json, source, status,
            hit_count, customer_notification_required, customer_notification_status,
            customer_notification_channel, customer_notification_notes,
            email_alert_sent, email_alert_status, rdap_json,
            detected_at, last_seen_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', 1, ?, ?, '', '', 0, 'Pending', '{}', ?, ?, ?)
        """,
        (
            domain,
            analysis["bank"],
            analysis.get("matched_official_domain", ""),
            analysis.get("similarity_score", 0.0),
            analysis["risk_score"],
            analysis["risk_level"],
            analysis["reason"],
            json.dumps(analysis.get("evidence", [])),
            source,
            notif_required,
            notif_status,
            now,
            now,
            now,
        ),
    )
    alert_id = cur.lastrowid

    conn.execute(
        "INSERT INTO alert_events (alert_id, source, event_note, recorded_at) VALUES (?, ?, ?, ?)",
        (alert_id, source, "Initial suspicious domain detection recorded automatically.", now),
    )

    for action_type, action_label in get_default_fraud_workflow_steps():
        conn.execute(
            """
            INSERT INTO fraud_workflow_actions
                (alert_id, action_type, action_label, status, remarks, updated_by, updated_at)
            VALUES (?, ?, ?, 'Pending', '', 'System', ?)
            """,
            (alert_id, action_type, action_label, now),
        )

    # Attempt optional email alert notification on newly created alert
    alert_snapshot = {
        "id": alert_id,
        "domain": domain,
        "target_bank": analysis["bank"],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "source": source,
        "reason": analysis["reason"],
        "detected_at": now,
    }
    sent, email_status = send_optional_email_alert(alert_snapshot)
    conn.execute(
        "UPDATE alerts SET email_alert_sent = ?, email_alert_status = ? WHERE id = ?",
        (1 if sent else 0, email_status, alert_id),
    )

    conn.commit()
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return serialize_alert(row), True


def serialize_alert(row) -> dict[str, Any]:
    """Convert a SQLite alert Row into a JSON-ready dict."""
    data = dict(row)
    try:
        data["evidence"] = json.loads(data.get("evidence_json") or "[]")
    except ValueError:
        data["evidence"] = []
    try:
        data["rdap"] = json.loads(data.get("rdap_json") or "{}")
    except ValueError:
        data["rdap"] = {}
    data["customer_notification_required"] = bool(data.get("customer_notification_required"))
    data["email_alert_sent"] = bool(data.get("email_alert_sent"))
    return data


def get_dashboard_stats(conn) -> dict[str, Any]:
    """Compute live alert statistics and breakdowns for the admin dashboard."""
    totals = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_risk,
            SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_risk,
            SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low_risk,
            SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS new_alerts,
            SUM(CASE WHEN status = 'Under Investigation' THEN 1 ELSE 0 END) AS investigating,
            SUM(CASE WHEN status = 'Customer Contacted' THEN 1 ELSE 0 END) AS customer_contacted,
            SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END) AS resolved,
            SUM(CASE WHEN status = 'False Positive' THEN 1 ELSE 0 END) AS false_positive,
            SUM(CASE WHEN customer_notification_status = 'Contacted' THEN 1 ELSE 0 END) AS notified_count
        FROM alerts
        """
    ).fetchone()

    by_bank = conn.execute(
        """
        SELECT target_bank, COUNT(*) AS count
        FROM alerts
        GROUP BY target_bank
        ORDER BY count DESC
        """
    ).fetchall()

    bank_count = conn.execute("SELECT COUNT(*) FROM official_domains WHERE verified = 1").fetchone()[0]
    collected_count = conn.execute("SELECT COUNT(*) FROM collected_domains").fetchone()[0]
    latest_alert = conn.execute("SELECT MAX(id), MAX(last_seen_at) FROM alerts").fetchone()

    return {
        "total_alerts": totals["total"] or 0,
        "high_risk": totals["high_risk"] or 0,
        "medium_risk": totals["medium_risk"] or 0,
        "low_risk": totals["low_risk"] or 0,
        "new_alerts": totals["new_alerts"] or 0,
        "investigating": totals["investigating"] or 0,
        "customer_contacted": totals["customer_contacted"] or 0,
        "resolved": totals["resolved"] or 0,
        "false_positive": totals["false_positive"] or 0,
        "notified_count": totals["notified_count"] or 0,
        "verified_domains_count": bank_count or 0,
        "collected_domains_count": collected_count or 0,
        "latest_alert_id": latest_alert[0] or 0,
        "latest_seen_at": latest_alert[1] or "",
        "by_bank": [{"bank": r["target_bank"], "count": r["count"]} for r in by_bank],
    }


def query_alerts(
    conn,
    search: str = "",
    risk_level: str = "",
    status: str = "",
    bank: str = "",
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Filter and retrieve real alert records from SQLite."""
    conditions: list[str] = []
    params: list[Any] = []

    if search.strip():
        like = f"%{search.strip()}%"
        conditions.append("(domain LIKE ? OR target_bank LIKE ? OR reason LIKE ?)")
        params.extend([like, like, like])
    if risk_level in {"Low", "Medium", "High"}:
        conditions.append("risk_level = ?")
        params.append(risk_level)
    if status in VALID_ALERT_STATUSES:
        conditions.append("status = ?")
        params.append(status)
    if bank.strip():
        conditions.append("target_bank = ?")
        params.append(bank.strip())

    where_sql = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    safe_limit = max(1, min(int(limit), 500))
    params.append(safe_limit)

    rows = conn.execute(
        f"SELECT * FROM alerts {where_sql} ORDER BY last_seen_at DESC, id DESC LIMIT ?",
        params,
    ).fetchall()
    return [serialize_alert(r) for r in rows]
