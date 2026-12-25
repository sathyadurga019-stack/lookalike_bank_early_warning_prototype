/* Shared frontend helpers for Lookalike Bank Domain Early Warning System */

(function () {
  "use strict";

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  function statusBadgeClass(status) {
    const slug = String(status || "new")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-");
    return `badge badge-status-${slug}`;
  }

  function riskBadgeClass(level) {
    const norm = String(level || "low").toLowerCase();
    if (norm === "high") return "badge badge-high";
    if (norm === "medium") return "badge badge-medium";
    return "badge badge-low";
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "—";
    try {
      const date = new Date(isoString);
      if (isNaN(date.getTime())) return isoString;
      return date.toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch (_e) {
      return isoString;
    }
  }

  function showToast(message, type = "info", durationMs = 4500) {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.setAttribute("role", "status");
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 0.25s ease";
      setTimeout(() => toast.remove(), 260);
    }, durationMs);
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const method = (options.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      headers["X-CSRF-Token"] = getCsrfToken();
    }
    if (options.body && typeof options.body !== "string") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }

    const response = await fetch(url, Object.assign({}, options, { headers }));
    let data = {};
    try {
      data = await response.json();
    } catch (_e) {
      data = {};
    }
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function initSidebarToggle() {
    const btn = document.getElementById("mobile-menu-btn");
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (!btn || !sidebar || !backdrop) return;

    const close = () => {
      sidebar.classList.remove("open");
      backdrop.classList.remove("open");
    };
    btn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
      backdrop.classList.toggle("open");
    });
    backdrop.addEventListener("click", close);
  }

  function localizeTimestamps() {
    document.querySelectorAll("[data-iso-time]").forEach((el) => {
      const iso = el.getAttribute("data-iso-time");
      if (iso) el.textContent = formatTimestamp(iso);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initSidebarToggle();
    localizeTimestamps();
  });

  window.BankSec = {
    apiFetch,
    escapeHtml,
    formatTimestamp,
    getCsrfToken,
    riskBadgeClass,
    showToast,
    statusBadgeClass,
  };
})();
