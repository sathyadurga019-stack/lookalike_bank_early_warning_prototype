"""Session-based authentication, password hashing, RBAC, CSRF, and audit logging."""

from __future__ import annotations

import secrets
from functools import wraps
from typing import Any, Callable

from flask import g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash

from backend.database import get_connection, utc_now_iso


def get_csrf_token() -> str:
    """Return or initialize a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> bool:
    """Validate CSRF token on state-changing authenticated browser requests."""
    session_token = session.get("csrf_token")
    if not session_token:
        return False
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    return secrets.compare_digest(session_token, provided)


def load_current_user() -> dict[str, Any] | None:
    """Load the logged-in user record from SQLite into flask.g."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, full_name, email, role, is_active, last_login_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if not row or not row["is_active"]:
        session.clear()
        return None
    return dict(row)


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    """Verify username and hashed password. Returns user dict or None."""
    cleaned_user = (username or "").strip()
    if not cleaned_user or not password:
        return None

    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND is_active = 1",
            (cleaned_user,),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return None

        now = utc_now_iso()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
        conn.commit()
        return {
            "id": row["id"],
            "username": row["username"],
            "full_name": row["full_name"],
            "email": row["email"],
            "role": row["role"],
            "last_login_at": now,
        }


def log_audit(conn, action: str, target: str = "", details: str = "", user: dict[str, Any] | None = None) -> None:
    """Record security-relevant admin/analyst actions in the audit_logs table."""
    actor = user if user is not None else getattr(g, "user", None)
    user_id = actor["id"] if actor else None
    username = actor["username"] if actor else "anonymous"
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, username, action, target, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, username, action, target, details, utc_now_iso()),
    )


def _is_api_request() -> bool:
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


def login_required(view: Callable) -> Callable:
    """Require an authenticated session for a page or API route."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not getattr(g, "user", None):
            if _is_api_request():
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login_page", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*allowed_roles: str) -> Callable:
    """Enforce role-based access control (RBAC) for privileged endpoints."""
    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "user", None)
            if not user:
                if _is_api_request():
                    return jsonify({"error": "Authentication required."}), 401
                return redirect(url_for("login_page", next=request.path))
            if user["role"] not in allowed_roles:
                if _is_api_request():
                    return jsonify(
                        {
                            "error": f"Insufficient permissions. Required role: {', '.join(allowed_roles)}."
                        }
                    ), 403
                from flask import render_template
                return render_template(
                    "error.html",
                    code=403,
                    title="Access Restricted",
                    message=(
                        f"Your account role ('{user['role']}') does not have permission to access this resource. "
                        f"Required role: {', '.join(allowed_roles)}."
                    ),
                ), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


def csrf_protect_api(view: Callable) -> Callable:
    """Require valid session CSRF token on authenticated state-changing JSON requests."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not verify_csrf_token():
            return jsonify({"error": "Invalid or missing CSRF token. Please refresh the page."}), 403
        return view(*args, **kwargs)
    return wrapped
