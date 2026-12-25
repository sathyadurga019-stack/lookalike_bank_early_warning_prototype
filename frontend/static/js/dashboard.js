/* Live dashboard auto-refresh, filtering, bar charts, and quick domain check */

(function () {
  "use strict";

  const { apiFetch, escapeHtml, formatTimestamp, riskBadgeClass, showToast, statusBadgeClass } =
    window.BankSec;

  let lastKnownAlertId = Number(document.body.dataset.latestAlertId || 0);
  let lastKnownSeenAt = document.body.dataset.latestSeenAt || "";
  let pollingTimer = null;

  function renderStats(stats) {
    const map = {
      "stat-total": stats.total_alerts,
      "stat-high": stats.high_risk,
      "stat-medium": stats.medium_risk,
      "stat-low": stats.low_risk,
      "stat-new": stats.new_alerts,
      "stat-notified": stats.notified_count,
    };
    Object.entries(map).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val ?? 0);
    });

    const total = Math.max(1, Number(stats.total_alerts || 0));
    const setBar = (barId, labelId, count) => {
      const bar = document.getElementById(barId);
      const lbl = document.getElementById(labelId);
      const pct = stats.total_alerts ? Math.round((count / total) * 100) : 0;
      if (bar) bar.style.width = `${pct}%`;
      if (lbl) lbl.textContent = `${count} (${pct}%)`;
    };

    setBar("bar-high", "lbl-high", stats.high_risk || 0);
    setBar("bar-medium", "lbl-medium", stats.medium_risk || 0);
    setBar("bar-low", "lbl-low", stats.low_risk || 0);

    const bankList = document.getElementById("bank-breakdown");
    if (bankList) {
      if (!stats.by_bank || !stats.by_bank.length) {
        bankList.innerHTML = '<div class="text-muted">No alerts recorded yet.</div>';
      } else {
        const maxCount = Math.max(...stats.by_bank.map((b) => b.count), 1);
        bankList.innerHTML = stats.by_bank
          .map((item) => {
            const pct = Math.round((item.count / maxCount) * 100);
            return `
              <div class="bar-row">
                <div class="bar-meta">
                  <span>${escapeHtml(item.bank)}</span>
                  <span class="mono">${item.count}</span>
                </div>
                <div class="bar-track">
                  <div class="bar-fill bar-accent" style="width:${pct}%"></div>
                </div>
              </div>`;
          })
          .join("");
      }
    }
  }

  function renderAlertsTable(alerts) {
    const tbody = document.getElementById("recent-alerts-body");
    if (!tbody) return;
    if (!alerts.length) {
      tbody.innerHTML =
        '<tr><td colspan="7" class="empty-cell">No suspicious-domain alerts match the current filter.</td></tr>';
      return;
    }

    tbody.innerHTML = alerts
      .map(
        (a) => `
        <tr>
          <td class="domain-cell">
            <a href="/alerts/${a.id}">${escapeHtml(a.domain)}</a>
            ${a.hit_count > 1 ? `<span class="text-muted" style="font-size:11px;font-weight:400;"> (${a.hit_count} hits)</span>` : ""}
          </td>
          <td>${escapeHtml(a.target_bank)}</td>
          <td><span class="${riskBadgeClass(a.risk_level)}">${escapeHtml(a.risk_level)} • ${a.risk_score}/100</span></td>
          <td><span class="${statusBadgeClass(a.status)}">${escapeHtml(a.status)}</span></td>
          <td class="text-secondary">${escapeHtml(a.customer_notification_status || "Not Required")}</td>
          <td class="text-muted" style="white-space:nowrap;">${escapeHtml(formatTimestamp(a.last_seen_at))}</td>
          <td><a class="btn btn-sm" href="/alerts/${a.id}">Investigate</a></td>
        </tr>`
      )
      .join("");
  }

  async function refreshDashboard(silent = true) {
    const q = (document.getElementById("dash-search")?.value || "").trim();
    const risk = document.getElementById("dash-risk")?.value || "";
    const status = document.getElementById("dash-status")?.value || "";
    const params = new URLSearchParams({ limit: "15" });
    if (q) params.set("q", q);
    if (risk) params.set("risk", risk);
    if (status) params.set("status", status);

    try {
      const data = await apiFetch(`/api/alerts?${params.toString()}`);
      renderStats(data.stats);
      renderAlertsTable(data.alerts);

      const newId = Number(data.stats.latest_alert_id || 0);
      const newSeen = data.stats.latest_seen_at || "";

      if (silent && (newId > lastKnownAlertId || (lastKnownSeenAt && newSeen > lastKnownSeenAt))) {
        const newest = data.alerts[0];
        if (newest) {
          showToast(
            `New suspicious domain alert: ${newest.domain} (${newest.risk_level} risk)`,
            "alert",
            6000
          );
        }
      }
      lastKnownAlertId = Math.max(lastKnownAlertId, newId);
      if (newSeen > lastKnownSeenAt) lastKnownSeenAt = newSeen;

      const syncEl = document.getElementById("last-sync-label");
      if (syncEl) {
        syncEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      }
    } catch (err) {
      if (!silent) showToast(err.message, "error");
    }
  }

  function initQuickCheck() {
    const form = document.getElementById("quick-check-form");
    const input = document.getElementById("quick-domain-input");
    const output = document.getElementById("quick-check-result");
    if (!form || !input || !output) return;

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const domain = input.value.trim();
      if (!domain) return;

      const btn = form.querySelector("button[type='submit']");
      btn.disabled = true;
      try {
        const res = await fetch("/api/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ hostname: domain, source: "Admin Quick Check" }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.reason || data.error || "Check failed");

        output.innerHTML = `
          <div style="margin-top:12px;padding:12px;border-radius:6px;border:1px solid var(--border-strong);background:rgba(0,0,0,0.22);">
            <div class="flex-row" style="justify-content:space-between;">
              <strong class="mono">${escapeHtml(data.domain)}</strong>
              <span class="${riskBadgeClass(data.risk_level)}">${escapeHtml(data.risk_level)} • ${data.risk_score}/100</span>
            </div>
            <div class="text-secondary" style="font-size:12.5px;margin-top:6px;">
              <strong>Target Bank:</strong> ${escapeHtml(data.bank)} |
              <strong>Suspicious:</strong> ${data.suspicious ? "Yes (Alert Recorded)" : "No"}
            </div>
            <div class="text-muted" style="font-size:12px;margin-top:4px;">${escapeHtml(data.reason)}</div>
          </div>`;

        if (data.suspicious) {
          showToast(`Suspicious domain detected & saved: ${data.domain}`, "alert");
          refreshDashboard(false);
        } else {
          showToast(`No strong phishing indicator for ${data.domain}`, "success");
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const refreshBtn = document.getElementById("btn-manual-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => refreshDashboard(false));
    }
    ["dash-search", "dash-risk", "dash-status"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener("input", () => refreshDashboard(false));
        el.addEventListener("change", () => refreshDashboard(false));
      }
    });

    initQuickCheck();
    // Auto-refresh every 5 seconds to capture live browser extension alerts
    pollingTimer = setInterval(() => refreshDashboard(true), 5000);
    window.addEventListener("beforeunload", () => {
      if (pollingTimer) clearInterval(pollingTimer);
    });
  });
})();
