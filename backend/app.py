"""Flask application for Early Warning System for Lookalike Bank Domains.

Academic prototype only - not for production banking deployment.
Run from project root: python -m backend.app
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_cors import CORS

from backend.alerts import (
    VALID_ALERT_STATUSES,
    VALID_NOTIFICATION_STATUSES,
    VALID_WORKFLOW_STATUSES,
    get_dashboard_stats,
    query_alerts,
    record_or_update_alert,
    serialize_alert,
)
from backend.authentication import (
    authenticate_user,
    csrf_protect_api,
    get_csrf_token,
    load_current_user,
    log_audit,
    login_required,
    roles_required,
    verify_csrf_token,
)
from backend.database import (
    BASE_DIR,
    get_active_banks_map,
    get_connection,
    init_db,
    utc_now_iso,
)
from backend.detection import analyze_domain, normalize_hostname
from backend.domain_collector import (
    SOURCE_DISCLAIMER,
    collect_from_certificate_transparency,
    collect_from_sample_dataset,
    lookup_rdap,
)

load_dotenv(BASE_DIR / ".env")


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key and env_key != "change-this-to-a-long-random-secret-before-deployment":
        return env_key
    secret_file = BASE_DIR / "instance" / "secret.key"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


def _is_safe_next_url(target: str) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    template_dir = BASE_DIR / "frontend" / "templates"
    static_dir = BASE_DIR / "frontend" / "static"

    app = Flask(
        __name__,
        template_folder=str(template_dir),
        static_folder=str(static_dir),
    )

    app.config.update(
        SECRET_KEY=_load_or_create_secret_key(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="banksec_session",
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB request cap
        DB_PATH=os.environ.get("DB_PATH", ""),
    )
    if test_config:
        app.config.update(test_config)
        if test_config.get("DB_PATH"):
            os.environ["DB_PATH"] = str(test_config["DB_PATH"])

    # Allow browser extension / local test clients to call ONLY public check & health endpoints
    CORS(
        app,
        resources={
            r"/api/check": {"origins": "*"},
            r"/api/health": {"origins": "*"},
        },
        methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    # Initialize database schema & seed demo data on startup
    init_db(db_path=app.config.get("DB_PATH") or None, seed=True)

    @app.before_request
    def _load_user():
        g.user = load_current_user()

    @app.context_processor
    def _inject_globals():
        return {
            "current_user": getattr(g, "user", None),
            "csrf_token": get_csrf_token,
            "smtp_enabled": os.environ.get("SMTP_ENABLED", "false").lower() == "true",
            "valid_alert_statuses": VALID_ALERT_STATUSES,
            "valid_notification_statuses": VALID_NOTIFICATION_STATUSES,
            "valid_workflow_statuses": VALID_WORKFLOW_STATUSES,
        }

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    # ------------------------------------------------------------------
    # Public & Auth Pages (NO public admin registration)
    # ------------------------------------------------------------------

    @app.get("/api/health")
    def api_health():
        return jsonify({"status": "ok", "service": "lookalike-bank-early-warning", "timestamp": utc_now_iso()})

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        if getattr(g, "user", None):
            return redirect(url_for("dashboard_page"))

        error = None
        if request.method == "POST":
            if not verify_csrf_token():
                error = "Security token expired. Please submit the login form again."
            else:
                username = request.form.get("username", "").strip()
                password = request.form.get("password", "")
                user = authenticate_user(username, password)
                if not user:
                    with get_connection() as conn:
                        log_audit(
                            conn,
                            "LOGIN_FAILED",
                            username or "unknown",
                            f"Failed login attempt from {request.remote_addr or 'local'}.",
                            user={"id": None, "username": username or "unknown"},
                        )
                        conn.commit()
                    error = "Invalid username or password."
                else:
                    session.clear()
                    session["user_id"] = user["id"]
                    session["role"] = user["role"]
                    get_csrf_token()
                    with get_connection() as conn:
                        log_audit(
                            conn,
                            "LOGIN_SUCCESS",
                            user["username"],
                            f"Signed in with role '{user['role']}'.",
                            user=user,
                        )
                        conn.commit()
                    next_url = request.args.get("next", "")
                    return redirect(next_url if _is_safe_next_url(next_url) else url_for("dashboard_page"))

        return render_template("login.html", error=error)

    @app.post("/logout")
    @login_required
    def logout_action():
        if not verify_csrf_token():
            return redirect(url_for("dashboard_page"))
        with get_connection() as conn:
            log_audit(conn, "LOGOUT", g.user["username"], "User signed out.")
            conn.commit()
        session.clear()
        return redirect(url_for("login_page"))

    # ------------------------------------------------------------------
    # Dashboard HTML Pages (Protected)
    # ------------------------------------------------------------------

    @app.get("/")
    @login_required
    def dashboard_page():
        with get_connection() as conn:
            stats = get_dashboard_stats(conn)
            recent_alerts = query_alerts(conn, limit=15)
            banks = get_active_banks_map(conn)
        return render_template(
            "dashboard.html",
            stats=stats,
            alerts=recent_alerts,
            banks=banks,
            active_nav="dashboard",
        )

    @app.get("/alerts")
    @login_required
    def alerts_page():
        search = request.args.get("q", "")
        risk = request.args.get("risk", "")
        status = request.args.get("status", "")
        bank = request.args.get("bank", "")
        with get_connection() as conn:
            alerts = query_alerts(conn, search=search, risk_level=risk, status=status, bank=bank, limit=200)
            banks = get_active_banks_map(conn)
            stats = get_dashboard_stats(conn)
        return render_template(
            "alerts.html",
            alerts=alerts,
            banks=banks,
            stats=stats,
            filters={"q": search, "risk": risk, "status": status, "bank": bank},
            active_nav="alerts",
        )

    @app.get("/alerts/<int:alert_id>")
    @login_required
    def alert_detail_page(alert_id: int):
        with get_connection() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return render_template(
                    "error.html",
                    code=404,
                    title="Alert Not Found",
                    message=f"No suspicious domain alert exists with ID #{alert_id}.",
                ), 404
            alert = serialize_alert(row)
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alert_events WHERE alert_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 50",
                    (alert_id,),
                ).fetchall()
            ]
            notes = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM investigation_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC",
                    (alert_id,),
                ).fetchall()
            ]
            workflow_steps = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM fraud_workflow_actions WHERE alert_id = ? ORDER BY id ASC",
                    (alert_id,),
                ).fetchall()
            ]
        return render_template(
            "alert_detail.html",
            alert=alert,
            events=events,
            notes=notes,
            workflow_steps=workflow_steps,
            active_nav="alerts",
        )

    @app.get("/banks")
    @login_required
    def banks_page():
        with get_connection() as conn:
            banks_rows = conn.execute("SELECT * FROM banks ORDER BY name ASC").fetchall()
            domains_rows = conn.execute(
                """
                SELECT d.*, b.name AS bank_name
                FROM official_domains d
                JOIN banks b ON b.id = d.bank_id
                ORDER BY b.name ASC, d.is_primary DESC, d.domain ASC
                """
            ).fetchall()
            domains_by_bank: dict[int, list[dict[str, Any]]] = {}
            for d in domains_rows:
                domains_by_bank.setdefault(d["bank_id"], []).append(dict(d))
            banks_full = []
            for b in banks_rows:
                item = dict(b)
                item["domains"] = domains_by_bank.get(b["id"], [])
                banks_full.append(item)
        return render_template("banks.html", banks=banks_full, active_nav="banks")

    @app.get("/collector")
    @login_required
    def collector_page():
        with get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM collected_domains ORDER BY is_suspicious DESC, risk_score DESC, observed_at DESC LIMIT 150"
            ).fetchall()
            collected = []
            for r in rows:
                item = dict(r)
                try:
                    item["evidence"] = json.loads(item.get("evidence_json") or "[]")
                except ValueError:
                    item["evidence"] = []
                collected.append(item)
        return render_template(
            "collector.html",
            collected=collected,
            disclaimer=SOURCE_DISCLAIMER,
            active_nav="collector",
        )

    @app.get("/simulator")
    @login_required
    def simulator_page():
        with get_connection() as conn:
            banks = get_active_banks_map(conn)
        return render_template("demo_simulator.html", banks=banks, active_nav="simulator")

    @app.get("/audit-logs")
    @roles_required("admin")
    def audit_logs_page():
        with get_connection() as conn:
            logs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200"
                ).fetchall()
            ]
            users = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, username, full_name, email, role, is_active, created_at, last_login_at FROM users ORDER BY role, username"
                ).fetchall()
            ]
        return render_template("audit_logs.html", logs=logs, users=users, active_nav="audit")

    # ------------------------------------------------------------------
    # Public Extension Detection Endpoint (Hostname ONLY)
    # ------------------------------------------------------------------

    @app.post("/api/check")
    def api_check_domain():
        """Accept ONLY hostname/domain from browser extension, analyze it, and alert if suspicious."""
        data = request.get_json(silent=True) or {}
        raw_input = data.get("hostname") or data.get("domain") or ""
        source = str(data.get("source") or "Browser Extension").strip()[:60]
        if source not in {"Browser Extension", "Demo Simulator", "Manual Check", "Admin Quick Check"}:
            source = "Browser Extension"

        host = normalize_hostname(str(raw_input))
        if not host:
            return jsonify(
                {
                    "domain": "",
                    "valid": False,
                    "suspicious": False,
                    "risk_score": 0,
                    "risk_level": "Low",
                    "bank": "Unknown",
                    "reason": "Missing or invalid hostname.",
                    "alert_recorded": False,
                }
            ), 400

        with get_connection() as conn:
            banks = get_active_banks_map(conn)
            result = analyze_domain(host, banks)
            alert_id = None
            alert_is_new = False
            alert_recorded = False

            if result["suspicious"]:
                alert, alert_is_new = record_or_update_alert(conn, result, source=source)
                alert_id = alert["id"]
                alert_recorded = True

        result["alert_recorded"] = alert_recorded
        result["alert_id"] = alert_id
        result["alert_is_new"] = alert_is_new
        return jsonify(result)

    # ------------------------------------------------------------------
    # Authenticated Admin / Analyst APIs
    # ------------------------------------------------------------------

    @app.get("/api/dashboard/stats")
    @login_required
    def api_dashboard_stats():
        with get_connection() as conn:
            stats = get_dashboard_stats(conn)
        return jsonify(stats)

    @app.get("/api/alerts")
    @login_required
    def api_get_alerts():
        search = request.args.get("q", "")
        risk = request.args.get("risk", "")
        status = request.args.get("status", "")
        bank = request.args.get("bank", "")
        limit = request.args.get("limit", 100)
        with get_connection() as conn:
            alerts = query_alerts(conn, search=search, risk_level=risk, status=status, bank=bank, limit=limit)
            stats = get_dashboard_stats(conn)
        return jsonify({"alerts": alerts, "stats": stats})

    @app.get("/api/alerts/<int:alert_id>")
    @login_required
    def api_get_alert_detail(alert_id: int):
        with get_connection() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return jsonify({"error": "Alert not found."}), 404
            notes = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM investigation_notes WHERE alert_id = ? ORDER BY created_at DESC, id DESC",
                    (alert_id,),
                ).fetchall()
            ]
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alert_events WHERE alert_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 50",
                    (alert_id,),
                ).fetchall()
            ]
            workflow = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM fraud_workflow_actions WHERE alert_id = ? ORDER BY id ASC",
                    (alert_id,),
                ).fetchall()
            ]
        return jsonify(
            {
                "alert": serialize_alert(row),
                "notes": notes,
                "events": events,
                "workflow_steps": workflow,
            }
        )

    @app.post("/api/alerts/<int:alert_id>/status")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_update_alert_status(alert_id: int):
        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status", "")).strip()
        if new_status not in VALID_ALERT_STATUSES:
            return jsonify({"error": f"Invalid status. Allowed: {', '.join(VALID_ALERT_STATUSES)}"}), 400

        now = utc_now_iso()
        with get_connection() as conn:
            existing = conn.execute("SELECT id, domain, status FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not existing:
                return jsonify({"error": "Alert not found."}), 404
            conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
                (new_status, now, alert_id),
            )
            conn.execute(
                "INSERT INTO alert_events (alert_id, source, event_note, recorded_at) VALUES (?, ?, ?, ?)",
                (alert_id, f"Analyst ({g.user['username']})", f"Status changed: {existing['status']} -> {new_status}", now),
            )
            log_audit(conn, "ALERT_STATUS_UPDATED", existing["domain"], f"{existing['status']} -> {new_status}")
            conn.commit()
            updated = serialize_alert(conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())
        return jsonify({"ok": True, "alert": updated})

    @app.post("/api/alerts/<int:alert_id>/notification")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_update_alert_notification(alert_id: int):
        data = request.get_json(silent=True) or {}
        required = 1 if bool(data.get("customer_notification_required")) else 0
        notif_status = str(data.get("customer_notification_status", "Not Required")).strip()
        channel = str(data.get("customer_notification_channel", "")).strip()[:120]
        notes = str(data.get("customer_notification_notes", "")).strip()[:1000]

        if notif_status not in VALID_NOTIFICATION_STATUSES:
            return jsonify({"error": "Invalid customer notification status."}), 400

        now = utc_now_iso()
        with get_connection() as conn:
            existing = conn.execute("SELECT id, domain FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not existing:
                return jsonify({"error": "Alert not found."}), 404
            conn.execute(
                """
                UPDATE alerts
                SET customer_notification_required = ?,
                    customer_notification_status = ?,
                    customer_notification_channel = ?,
                    customer_notification_notes = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (required, notif_status, channel, notes, now, alert_id),
            )
            conn.execute(
                "INSERT INTO alert_events (alert_id, source, event_note, recorded_at) VALUES (?, ?, ?, ?)",
                (
                    alert_id,
                    f"Analyst ({g.user['username']})",
                    f"Customer notification updated: required={'Yes' if required else 'No'}, status={notif_status}",
                    now,
                ),
            )
            log_audit(
                conn,
                "CUSTOMER_NOTIFICATION_UPDATED",
                existing["domain"],
                f"Required={'Yes' if required else 'No'}, Status={notif_status}, Channel={channel or 'N/A'}",
            )
            conn.commit()
            updated = serialize_alert(conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())
        return jsonify({"ok": True, "alert": updated})

    @app.post("/api/alerts/<int:alert_id>/notes")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_add_investigation_note(alert_id: int):
        data = request.get_json(silent=True) or {}
        note_text = str(data.get("note", "")).strip()
        if not note_text or len(note_text) > 2000:
            return jsonify({"error": "Note must be between 1 and 2000 characters."}), 400

        now = utc_now_iso()
        with get_connection() as conn:
            existing = conn.execute("SELECT id, domain FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not existing:
                return jsonify({"error": "Alert not found."}), 404
            cur = conn.execute(
                """
                INSERT INTO investigation_notes (alert_id, author_id, author_name, note, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (alert_id, g.user["id"], g.user["full_name"], note_text, now),
            )
            conn.execute("UPDATE alerts SET updated_at = ? WHERE id = ?", (now, alert_id))
            log_audit(conn, "INVESTIGATION_NOTE_ADDED", existing["domain"], note_text[:120])
            conn.commit()
            note_row = dict(
                conn.execute("SELECT * FROM investigation_notes WHERE id = ?", (cur.lastrowid,)).fetchone()
            )
        return jsonify({"ok": True, "note": note_row}), 201

    @app.post("/api/alerts/<int:alert_id>/workflow/<int:step_id>")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_update_workflow_step(alert_id: int, step_id: int):
        data = request.get_json(silent=True) or {}
        step_status = str(data.get("status", "")).strip()
        remarks = str(data.get("remarks", "")).strip()[:500]
        if step_status not in VALID_WORKFLOW_STATUSES:
            return jsonify({"error": "Invalid workflow step status."}), 400

        now = utc_now_iso()
        with get_connection() as conn:
            step = conn.execute(
                "SELECT * FROM fraud_workflow_actions WHERE id = ? AND alert_id = ?",
                (step_id, alert_id),
            ).fetchone()
            if not step:
                return jsonify({"error": "Workflow step not found."}), 404
            conn.execute(
                """
                UPDATE fraud_workflow_actions
                SET status = ?, remarks = ?, updated_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (step_status, remarks, g.user["full_name"], now, step_id),
            )
            alert_domain = conn.execute("SELECT domain FROM alerts WHERE id = ?", (alert_id,)).fetchone()["domain"]
            log_audit(conn, "FRAUD_WORKFLOW_UPDATED", alert_domain, f"{step['action_type']} -> {step_status}")
            conn.commit()
            updated = dict(conn.execute("SELECT * FROM fraud_workflow_actions WHERE id = ?", (step_id,)).fetchone())
        return jsonify({"ok": True, "step": updated})

    @app.post("/api/alerts/<int:alert_id>/rdap")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_enrich_alert_rdap(alert_id: int):
        with get_connection() as conn:
            row = conn.execute("SELECT id, domain FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return jsonify({"error": "Alert not found."}), 404
            rdap_result = lookup_rdap(row["domain"])
            conn.execute(
                "UPDATE alerts SET rdap_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(rdap_result), utc_now_iso(), alert_id),
            )
            log_audit(conn, "RDAP_LOOKUP", row["domain"], f"ok={rdap_result.get('ok')}")
            conn.commit()
        return jsonify(rdap_result)

    # ------------------------------------------------------------------
    # Bank & Official Domain Management APIs (Admin only for edits)
    # ------------------------------------------------------------------

    @app.get("/api/banks")
    @login_required
    def api_list_banks():
        with get_connection() as conn:
            banks = get_active_banks_map(conn)
        return jsonify({"banks": banks})

    @app.post("/api/banks")
    @roles_required("admin")
    @csrf_protect_api
    def api_create_bank():
        data = request.get_json(silent=True) or {}
        name = str(data.get("name", "")).strip()[:100]
        short_code = str(data.get("short_code", "")).strip().upper()[:20]
        country = str(data.get("country", "India")).strip()[:60]
        security_email = str(data.get("security_email", "")).strip()[:120]
        website_note = str(data.get("website_note", "")).strip()[:250]
        primary_domain = normalize_hostname(str(data.get("domain", "")))

        if not name or not short_code:
            return jsonify({"error": "Bank name and short code are required."}), 400
        if primary_domain and "." not in primary_domain:
            return jsonify({"error": "Please enter a valid official domain (e.g., examplebank.com)."}), 400

        now = utc_now_iso()
        try:
            with get_connection() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO banks (name, short_code, country, website_note, security_email, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (name, short_code, country, website_note, security_email, now, now),
                )
                bank_id = cur.lastrowid
                if primary_domain:
                    conn.execute(
                        """
                        INSERT INTO official_domains (bank_id, domain, is_primary, verified, notes, created_at, updated_at)
                        VALUES (?, ?, 1, 1, 'Added via Admin Console', ?, ?)
                        """,
                        (bank_id, primary_domain, now, now),
                    )
                log_audit(conn, "BANK_CREATED", name, f"code={short_code}, primary_domain={primary_domain or 'none'}")
                conn.commit()
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                return jsonify({"error": "A bank or official domain with that name already exists."}), 409
            return jsonify({"error": "Could not create bank record."}), 500
        return jsonify({"ok": True, "bank_id": bank_id}), 201

    @app.post("/api/banks/<int:bank_id>/domains")
    @roles_required("admin")
    @csrf_protect_api
    def api_add_official_domain(bank_id: int):
        data = request.get_json(silent=True) or {}
        domain = normalize_hostname(str(data.get("domain", "")))
        notes = str(data.get("notes", "")).strip()[:250]
        is_primary = 1 if bool(data.get("is_primary")) else 0

        if not domain or "." not in domain:
            return jsonify({"error": "Please provide a valid domain name."}), 400

        now = utc_now_iso()
        try:
            with get_connection() as conn:
                bank = conn.execute("SELECT id, name FROM banks WHERE id = ?", (bank_id,)).fetchone()
                if not bank:
                    return jsonify({"error": "Bank not found."}), 404
                conn.execute(
                    """
                    INSERT INTO official_domains (bank_id, domain, is_primary, verified, notes, created_at, updated_at)
                    VALUES (?, ?, ?, 1, ?, ?, ?)
                    """,
                    (bank_id, domain, is_primary, notes, now, now),
                )
                log_audit(conn, "OFFICIAL_DOMAIN_ADDED", domain, f"bank={bank['name']}")
                conn.commit()
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                return jsonify({"error": f"Domain '{domain}' is already registered."}), 409
            return jsonify({"error": "Unable to add domain."}), 500
        return jsonify({"ok": True, "domain": domain}), 201

    @app.put("/api/official-domains/<int:domain_id>")
    @roles_required("admin")
    @csrf_protect_api
    def api_update_official_domain(domain_id: int):
        data = request.get_json(silent=True) or {}
        new_domain = normalize_hostname(str(data.get("domain", "")))
        notes = str(data.get("notes", "")).strip()[:250]
        verified = 1 if bool(data.get("verified", True)) else 0
        if not new_domain or "." not in new_domain:
            return jsonify({"error": "Invalid domain name."}), 400

        try:
            with get_connection() as conn:
                existing = conn.execute("SELECT * FROM official_domains WHERE id = ?", (domain_id,)).fetchone()
                if not existing:
                    return jsonify({"error": "Official domain not found."}), 404
                conn.execute(
                    "UPDATE official_domains SET domain = ?, notes = ?, verified = ?, updated_at = ? WHERE id = ?",
                    (new_domain, notes, verified, utc_now_iso(), domain_id),
                )
                log_audit(conn, "OFFICIAL_DOMAIN_UPDATED", new_domain, f"prev={existing['domain']}, verified={verified}")
                conn.commit()
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                return jsonify({"error": "That domain already exists in the database."}), 409
            return jsonify({"error": "Unable to update domain."}), 500
        return jsonify({"ok": True})

    @app.delete("/api/official-domains/<int:domain_id>")
    @roles_required("admin")
    @csrf_protect_api
    def api_delete_official_domain(domain_id: int):
        with get_connection() as conn:
            existing = conn.execute("SELECT domain FROM official_domains WHERE id = ?", (domain_id,)).fetchone()
            if not existing:
                return jsonify({"error": "Official domain not found."}), 404
            conn.execute("DELETE FROM official_domains WHERE id = ?", (domain_id,))
            log_audit(conn, "OFFICIAL_DOMAIN_DELETED", existing["domain"], "Removed from verified list.")
            conn.commit()
        return jsonify({"ok": True})

    # ------------------------------------------------------------------
    # Domain Intelligence Collector APIs
    # ------------------------------------------------------------------

    @app.post("/api/collector/sample")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_collect_sample():
        with get_connection() as conn:
            res = collect_from_sample_dataset(conn)
            log_audit(conn, "COLLECTOR_SAMPLE_RUN", "sample_domains.json", f"count={res.get('count', 0)}")
            conn.commit()
        return jsonify(res)

    @app.post("/api/collector/ct")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_collect_ct():
        data = request.get_json(silent=True) or {}
        keyword = str(data.get("keyword", "")).strip()
        limit = int(data.get("limit", 20) or 20)
        with get_connection() as conn:
            res = collect_from_certificate_transparency(conn, keyword, limit=limit)
            log_audit(conn, "COLLECTOR_CT_RUN", keyword, f"ok={res.get('ok')}, count={res.get('count', 0)}")
            conn.commit()
        return jsonify(res), (200 if res.get("ok") else 502)

    @app.post("/api/collector/rdap")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_collector_rdap():
        data = request.get_json(silent=True) or {}
        domain = str(data.get("domain", "")).strip()
        res = lookup_rdap(domain)
        with get_connection() as conn:
            log_audit(conn, "COLLECTOR_RDAP_LOOKUP", res.get("domain", domain), f"ok={res.get('ok')}")
            conn.commit()
        return jsonify(res), (200 if res.get("ok") else 400)

    @app.post("/api/collector/<int:item_id>/promote")
    @roles_required("admin", "analyst")
    @csrf_protect_api
    def api_promote_collected(item_id: int):
        with get_connection() as conn:
            item = conn.execute("SELECT * FROM collected_domains WHERE id = ?", (item_id,)).fetchone()
            if not item:
                return jsonify({"error": "Collected domain not found."}), 404
            banks = get_active_banks_map(conn)
            analysis = analyze_domain(item["domain"], banks)
            if not analysis["suspicious"]:
                return jsonify({"error": "Only suspicious domains can be promoted to alerts."}), 400
            alert, is_new = record_or_update_alert(conn, analysis, source=item["source"])
            conn.execute("UPDATE collected_domains SET promoted_alert_id = ? WHERE id = ?", (alert["id"], item_id))
            log_audit(conn, "COLLECTED_DOMAIN_PROMOTED", item["domain"], f"alert_id={alert['id']}, is_new={is_new}")
            conn.commit()
        return jsonify({"ok": True, "alert": alert, "is_new": is_new})

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return render_template("error.html", code=404, title="Page Not Found", message="The requested resource does not exist."), 404

    @app.errorhandler(500)
    def handle_500(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("error.html", code=500, title="Internal Server Error", message="An unexpected error occurred on the server."), 500

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
