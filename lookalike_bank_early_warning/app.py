from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from rapidfuzz import fuzz
from urllib.parse import urlparse
import sqlite3, os
from datetime import datetime, timezone

app = Flask(__name__)
CORS(app)  # Prototype only. Restrict origins before production.

DB_PATH = os.environ.get("DB_PATH", "alerts.db")

# Demo list: replace/add verified official domains for the banks in your project.
BANKS = {
    "SBI": ["sbi.co.in", "onlinesbi.sbi"],
    "HDFC Bank": ["hdfcbank.com"],
    "ICICI Bank": ["icicibank.com"],
    "Axis Bank": ["axisbank.com"],
}

SUSPICIOUS_WORDS = {
    "login", "secure", "verify", "update", "banking", "account",
    "sbi", "hdfc", "icici", "axis", "netbanking"
}

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                bank TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New'
            )
        """)

def normalize_domain(value):
    value = (value or "").strip().lower()
    if not value:
        return ""
    # Accept either a hostname or a full URL.
    parsed = urlparse(value if "://" in value else "//" + value)
    host = (parsed.hostname or "").strip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return host

def is_same_or_subdomain(host, official):
    return host == official or host.endswith("." + official)

def assess_domain(domain):
    host = normalize_domain(domain)
    if not host or "." not in host:
        return {"domain": host, "suspicious": False, "risk_score": 0,
                "risk_level": "Unknown", "bank": "Unknown",
                "reason": "Invalid or incomplete domain"}

    # Exact official domains and their subdomains are treated as trusted in this demo.
    for bank, official_domains in BANKS.items():
        if any(is_same_or_subdomain(host, official) for official in official_domains):
            return {"domain": host, "suspicious": False, "risk_score": 0,
                    "risk_level": "Low", "bank": bank,
                    "reason": "Matches a configured official bank domain"}

    labels = host.split(".")
    registered_candidate = ".".join(labels[-2:]) if len(labels) >= 2 else host
    best = {"score": 0, "bank": "Unknown", "official": ""}
    for bank, official_domains in BANKS.items():
        for official in official_domains:
            official_label = official.split(".")[0]
            candidate_label = labels[-2] if len(labels) >= 2 else labels[0]
            score = fuzz.ratio(candidate_label, official_label)
            if score > best["score"]:
                best = {"score": score, "bank": bank, "official": official}

    keyword_hits = sorted(word for word in SUSPICIOUS_WORDS if word in host)
    score = 0
    reasons = []
    if best["score"] >= 75:
        score += min(75, int(best["score"] * 0.75))
        reasons.append(f"Name resembles {best['bank']} ({best['official']})")
    if keyword_hits:
        score += min(20, 7 * len(keyword_hits))
        reasons.append("Contains banking/security keywords: " + ", ".join(keyword_hits))
    if "-" in host:
        score += 5
        reasons.append("Contains hyphenated domain name")

    score = min(score, 100)
    # This is a heuristic prototype, not a definitive malware/phishing verdict.
    suspicious = score >= 55
    level = "High" if score >= 75 else "Medium" if score >= 55 else "Low"
    return {
        "domain": host,
        "suspicious": suspicious,
        "risk_score": score,
        "risk_level": level,
        "bank": best["bank"] if best["score"] >= 50 else "Unknown",
        "reason": "; ".join(reasons) if reasons else "No strong lookalike indicators detected"
    }

@app.post("/api/check")
def check_domain():
    data = request.get_json(silent=True) or {}
    result = assess_domain(data.get("domain", ""))
    if result["suspicious"]:
        with db() as conn:
            conn.execute("""
                INSERT INTO alerts(domain, bank, risk_score, risk_level, reason, detected_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                result["domain"], result["bank"], result["risk_score"],
                result["risk_level"], result["reason"],
                datetime.now(timezone.utc).isoformat()
            ))
    return jsonify(result)

@app.get("/api/alerts")
def get_alerts():
    with db() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 200").fetchall()
    return jsonify([dict(row) for row in rows])

@app.post("/api/alerts/<int:alert_id>/status")
def update_status(alert_id):
    data = request.get_json(silent=True) or {}
    status = data.get("status", "Under Investigation")
    allowed = {"New", "Under Investigation", "Customer Contacted", "Resolved", "False Positive"}
    if status not in allowed:
        return jsonify({"error": "Invalid status"}), 400
    with db() as conn:
        cur = conn.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        if cur.rowcount == 0:
            return jsonify({"error": "Alert not found"}), 404
    return jsonify({"ok": True})

@app.get("/")
def dashboard():
    return render_template("dashboard.html")

if __name__ == "__main__":
    init_db()
    # Local development only. Do not expose this debug server to the public internet.
    app.run(host="127.0.0.1", port=5000, debug=True)
