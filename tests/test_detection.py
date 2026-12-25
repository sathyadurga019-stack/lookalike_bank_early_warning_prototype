"""Comprehensive automated tests for the Early Warning System for Lookalike Bank Domains.

Covers all 6 required project test scenarios plus detection edge cases, authentication,
RBAC, CSRF protection, bank domain CRUD, and collector sample mode.

Run with: pytest -v
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from backend.app import create_app
from backend.database import get_active_banks_map, get_connection
from backend.detection import analyze_domain, normalize_hostname


def _extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    # Match either meta tag or hidden form input
    meta_match = re.search(r'name="csrf-token"\s+content="([^"]+)"', text)
    if meta_match:
        return meta_match.group(1)
    input_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    return input_match.group(1) if input_match else ""


def _login(client, username: str, password: str):
    login_get = client.get("/login")
    csrf = _extract_csrf(login_get.data)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=True,
    )


@pytest.fixture()
def app_and_client(tmp_path: Path):
    db_file = tmp_path / "test_ews.db"
    app = create_app(
        {
            "TESTING": True,
            "DB_PATH": str(db_file),
            "SECRET_KEY": "test-secret-key-for-pytest-only-1234567890",
        }
    )
    client = app.test_client()
    yield app, client


# ---------------------------------------------------------------------------
# Unit tests for detection engine
# ---------------------------------------------------------------------------

def test_hostname_normalization_strips_url_secrets():
    raw = "https://user:pass@HDFCBank-Verify.Test:8443/login?otp=999999#step2"
    assert normalize_hostname(raw) == "hdfcbank-verify.test"
    assert normalize_hostname("") == ""


def test_scenario_1_genuine_bank_domains_not_flagged(app_and_client):
    app, client = app_and_client
    with app.app_context():
        with get_connection() as conn:
            banks = get_active_banks_map(conn)

    genuine_samples = [
        "sbi.co.in",
        "www.sbi.co.in",
        "onlinesbi.sbi",
        "retail.onlinesbi.sbi",
        "hdfcbank.com",
        "netbanking.hdfcbank.com",
        "icicibank.com",
        "infinity.icicibank.com",
        "axisbank.com",
        "omni.axisbank.co.in",
    ]
    for domain in genuine_samples:
        result = analyze_domain(domain, banks)
        assert result["is_official"] is True, f"{domain} should be recognized as official"
        assert result["suspicious"] is False, f"{domain} must NOT trigger warning"
        assert result["risk_score"] == 0

        resp = client.post("/api/check", json={"hostname": domain})
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["suspicious"] is False
        assert body["alert_recorded"] is False


def test_benign_unrelated_domains_not_flagged(app_and_client):
    app, _ = app_and_client
    with app.app_context():
        with get_connection() as conn:
            banks = get_active_banks_map(conn)

    for domain in [
        "google.com",
        "wikipedia.org",
        "analysis.com",  # Contains "axis" as substring inside word - must NOT falsely match
        "community-library-portal.example",
        "university-student-hub.test",
        "127.0.0.1",
        "localhost",
    ]:
        res = analyze_domain(domain, banks)
        assert res["suspicious"] is False, f"Unexpected false positive on {domain}: {res}"


def test_scenario_2_lookalike_domains_trigger_warning(app_and_client):
    app, _ = app_and_client
    with app.app_context():
        with get_connection() as conn:
            banks = get_active_banks_map(conn)

    cases = [
        ("onlinesbi-secure-login.test", "SBI", "High"),
        ("sb1-kyc-update.example", "SBI", "High"),
        ("hdfcbnk-netbanking.example", "HDFC Bank", "High"),
        ("icicibank.secure-alert-center.test", "ICICI Bank", "High"),
        ("ic1c1bank-login.example", "ICICI Bank", "High"),
        ("axlsbank-support.example", "Axis Bank", "High"),
        ("sbi-rewards-portal.example", "SBI", "Medium"),
        ("axis-card-info.test", "Axis Bank", "Medium"),
    ]
    for domain, expected_bank, expected_level in cases:
        res = analyze_domain(domain, banks)
        assert res["suspicious"] is True, f"Expected suspicious for {domain}: {res}"
        assert res["bank"] == expected_bank, f"Expected {expected_bank} for {domain}, got {res['bank']}"
        assert res["risk_level"] == expected_level, f"Expected {expected_level} for {domain}, got {res}"
        assert len(res["evidence"]) >= 1


# ---------------------------------------------------------------------------
# Integration tests covering Scenarios 3, 4, 5, and 6
# ---------------------------------------------------------------------------

def test_scenarios_3_to_6_end_to_end_alert_lifecycle(app_and_client):
    app, client = app_and_client

    # Scenario 3: Extension reports a suspicious domain -> backend saves alert in SQLite
    target_domain = "hdfcbank-urgent-kyc-verify.test"
    check_resp = client.post("/api/check", json={"hostname": target_domain, "source": "Browser Extension"})
    assert check_resp.status_code == 200
    check_data = check_resp.get_json()
    assert check_data["suspicious"] is True
    assert check_data["alert_recorded"] is True
    assert check_data["alert_is_new"] is True
    alert_id = check_data["alert_id"]
    assert isinstance(alert_id, int)

    # Confirm repeat visit increments hit_count instead of duplicating row
    repeat_resp = client.post("/api/check", json={"hostname": target_domain, "source": "Browser Extension"})
    repeat_data = repeat_resp.get_json()
    assert repeat_data["alert_id"] == alert_id
    assert repeat_data["alert_is_new"] is False

    # Unauthenticated access to admin dashboard & APIs must be denied
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/").status_code == 302

    # Sign in as authorized administrator
    login_resp = _login(client, "admin", "Admin@BankSec2026!")
    assert login_resp.status_code == 200
    assert b"Cybersecurity Admin Dashboard" in login_resp.data
    csrf = _extract_csrf(login_resp.data)
    assert csrf

    # Scenario 4: Admin dashboard displays the suspicious alert from SQLite
    alerts_resp = client.get("/api/alerts?q=hdfcbank-urgent-kyc-verify")
    assert alerts_resp.status_code == 200
    alerts_json = alerts_resp.get_json()
    assert any(a["domain"] == target_domain and a["hit_count"] == 2 for a in alerts_json["alerts"])

    detail_page = client.get(f"/alerts/{alert_id}")
    assert detail_page.status_code == 200
    assert target_domain.encode() in detail_page.data

    # Scenario 5: Admin updates investigation status -> persisted in SQLite
    status_resp = client.post(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Under Investigation"},
        headers={"X-CSRF-Token": csrf},
    )
    assert status_resp.status_code == 200
    assert status_resp.get_json()["alert"]["status"] == "Under Investigation"

    # Reject invalid status values
    bad_status = client.post(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Hacked"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_status.status_code == 400

    # Scenario 6: Admin records customer notification status -> dashboard reflects update
    notif_resp = client.post(
        f"/api/alerts/{alert_id}/notification",
        json={
            "customer_notification_required": True,
            "customer_notification_status": "Contacted",
            "customer_notification_channel": "Verified Bank SMS Advisory",
            "customer_notification_notes": "General awareness notice sent without identifying specific visitor.",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert notif_resp.status_code == 200
    updated_alert = notif_resp.get_json()["alert"]
    assert updated_alert["customer_notification_required"] is True
    assert updated_alert["customer_notification_status"] == "Contacted"

    # Confirm dashboard stats reflect the notification count update
    stats_resp = client.get("/api/dashboard/stats")
    assert stats_resp.status_code == 200
    assert stats_resp.get_json()["notified_count"] >= 2  # 1 seeded + 1 updated

    # Add investigation note and update workflow step
    note_resp = client.post(
        f"/api/alerts/{alert_id}/notes",
        json={"note": "Submitted demo abuse report draft."},
        headers={"X-CSRF-Token": csrf},
    )
    assert note_resp.status_code == 201


def test_rbac_viewer_read_only_and_bank_crud_admin_only(app_and_client):
    _, client = app_and_client

    # Login as viewer (read-only role)
    viewer_resp = _login(client, "viewer", "Viewer@BankSec2026!")
    viewer_csrf = _extract_csrf(viewer_resp.data)
    assert viewer_resp.status_code == 200

    # Viewer can read alerts, but CANNOT modify status, add banks, or open audit logs
    assert client.get("/api/alerts").status_code == 200
    assert client.get("/audit-logs").status_code == 403
    assert client.post(
        "/api/alerts/1/status",
        json={"status": "Resolved"},
        headers={"X-CSRF-Token": viewer_csrf},
    ).status_code == 403
    assert client.post(
        "/api/banks",
        json={"name": "Test Bank", "short_code": "TST", "domain": "testbank.example"},
        headers={"X-CSRF-Token": viewer_csrf},
    ).status_code == 403

    # Logout and login as admin
    client.post("/logout", data={"csrf_token": viewer_csrf})
    admin_resp = _login(client, "admin", "Admin@BankSec2026!")
    admin_csrf = _extract_csrf(admin_resp.data)

    # Admin can add bank & official domain
    create_bank = client.post(
        "/api/banks",
        json={
            "name": "Kotak Demo Bank",
            "short_code": "KOTAK",
            "domain": "kotakdemo.example",
            "security_email": "soc@kotakdemo.local",
        },
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert create_bank.status_code == 201
    assert client.get("/audit-logs").status_code == 200

    # Newly added official domain is immediately trusted by /api/check
    trust_check = client.post("/api/check", json={"hostname": "www.kotakdemo.example"})
    assert trust_check.get_json()["is_official"] is True
    assert trust_check.get_json()["suspicious"] is False


def test_collector_sample_dataset_and_rdap_demo_tld(app_and_client):
    _, client = app_and_client
    login_resp = _login(client, "analyst", "Analyst@BankSec2026!")
    csrf = _extract_csrf(login_resp.data)

    sample_resp = client.post("/api/collector/sample", headers={"X-CSRF-Token": csrf})
    assert sample_resp.status_code == 200
    data = sample_resp.get_json()
    assert data["ok"] is True
    assert data["count"] >= 10
    assert data["suspicious_count"] >= 5

    # RDAP on RFC 2606 .test domain returns structured reserved notice cleanly
    rdap_resp = client.post(
        "/api/collector/rdap",
        json={"domain": "onlinesbi-secure-login.test"},
        headers={"X-CSRF-Token": csrf},
    )
    assert rdap_resp.status_code == 200
    assert rdap_resp.get_json()["registered"] is False


def test_csrf_required_on_authenticated_mutations(app_and_client):
    _, client = app_and_client
    _login(client, "admin", "Admin@BankSec2026!")

    # Missing CSRF token must be rejected with 403
    resp = client.post("/api/alerts/1/status", json={"status": "Resolved"})
    assert resp.status_code == 403
