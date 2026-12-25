/* Alert investigation detail page interactions */

(function () {
  "use strict";

  const { apiFetch, escapeHtml, formatTimestamp, showToast, statusBadgeClass } = window.BankSec;

  document.addEventListener("DOMContentLoaded", () => {
    const container = document.getElementById("alert-detail-root");
    if (!container) return;
    const alertId = container.dataset.alertId;

    // 1. Update Investigation Status
    const statusForm = document.getElementById("status-form");
    if (statusForm) {
      statusForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const statusVal = document.getElementById("alert-status-select").value;
        try {
          const data = await apiFetch(`/api/alerts/${alertId}/status`, {
            method: "POST",
            body: { status: statusVal },
          });
          const badge = document.getElementById("header-status-badge");
          if (badge) {
            badge.className = statusBadgeClass(data.alert.status);
            badge.textContent = data.alert.status;
          }
          showToast(`Investigation status updated to '${data.alert.status}'.`, "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }

    // 2. Customer Notification Tracking
    const notifForm = document.getElementById("notification-form");
    if (notifForm) {
      notifForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const payload = {
          customer_notification_required: document.getElementById("notif-required").checked,
          customer_notification_status: document.getElementById("notif-status").value,
          customer_notification_channel: document.getElementById("notif-channel").value.trim(),
          customer_notification_notes: document.getElementById("notif-notes").value.trim(),
        };
        try {
          const data = await apiFetch(`/api/alerts/${alertId}/notification`, {
            method: "POST",
            body: payload,
          });
          const summary = document.getElementById("notif-status-summary");
          if (summary) summary.textContent = data.alert.customer_notification_status;
          showToast("Customer notification tracking updated.", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }

    // 3. Add Investigation Note
    const noteForm = document.getElementById("note-form");
    if (noteForm) {
      noteForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const textarea = document.getElementById("note-text");
        const noteText = textarea.value.trim();
        if (!noteText) return;
        try {
          const data = await apiFetch(`/api/alerts/${alertId}/notes`, {
            method: "POST",
            body: { note: noteText },
          });
          textarea.value = "";
          const list = document.getElementById("notes-list");
          if (list) {
            const empty = list.querySelector(".empty-notes");
            if (empty) empty.remove();
            const item = document.createElement("div");
            item.className = "timeline-item";
            item.innerHTML = `
              <div class="timeline-meta">
                <strong>${escapeHtml(data.note.author_name)}</strong> • ${escapeHtml(formatTimestamp(data.note.created_at))}
              </div>
              <div>${escapeHtml(data.note.note)}</div>`;
            list.prepend(item);
          }
          showToast("Investigation note recorded.", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    }

    // 4. Fraud Prevention Workflow Steps
    document.querySelectorAll(".workflow-save-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const stepId = btn.dataset.stepId;
        const row = btn.closest(".workflow-row");
        const statusSel = row.querySelector(".workflow-status-select");
        const remarksInput = row.querySelector(".workflow-remarks-input");
        try {
          const data = await apiFetch(`/api/alerts/${alertId}/workflow/${stepId}`, {
            method: "POST",
            body: {
              status: statusSel.value,
              remarks: remarksInput.value.trim(),
            },
          });
          const meta = row.querySelector(".workflow-meta");
          if (meta) {
            meta.textContent = `Updated by ${data.step.updated_by} • ${formatTimestamp(data.step.updated_at)}`;
          }
          showToast("Workflow step saved (advisory record only).", "success");
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    });

    // 5. RDAP Enrichment
    const rdapBtn = document.getElementById("btn-fetch-rdap");
    if (rdapBtn) {
      rdapBtn.addEventListener("click", async () => {
        rdapBtn.disabled = true;
        rdapBtn.textContent = "Querying RDAP...";
        try {
          const data = await apiFetch(`/api/alerts/${alertId}/rdap`, { method: "POST" });
          const box = document.getElementById("rdap-output");
          if (box) {
            box.innerHTML = `<pre class="mono" style="margin:0;white-space:pre-wrap;font-size:12px;color:#cbd5e1;">${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
          }
          showToast(data.ok ? "RDAP intelligence updated." : (data.error || "RDAP unavailable"), data.ok ? "success" : "alert");
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          rdapBtn.disabled = false;
          rdapBtn.textContent = "Fetch RDAP Metadata";
        }
      });
    }
  });
})();
