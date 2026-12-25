/* BankSec Early Warning - Extension Popup Script */

(function () {
  "use strict";

  const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";

  function renderResult(domain, result) {
    const domainEl = document.getElementById("current-domain");
    const badgeEl = document.getElementById("status-badge");
    const reasonEl = document.getElementById("status-reason");

    domainEl.textContent = domain || "(non-web tab)";

    if (!domain) {
      badgeEl.className = "badge offline";
      badgeEl.textContent = "Not Applicable";
      reasonEl.textContent = "Open an http:// or https:// website to inspect its hostname.";
      return;
    }

    if (!result || result.offline) {
      badgeEl.className = "badge offline";
      badgeEl.textContent = "Backend Offline";
      reasonEl.textContent =
        (result && result.reason) ||
        "Start the Flask backend on http://127.0.0.1:5000 and click Re-check.";
      return;
    }

    if (result.is_official) {
      badgeEl.className = "badge low";
      badgeEl.textContent = `Verified Official • ${result.bank}`;
      reasonEl.textContent = result.reason || "Matches a configured genuine bank domain.";
      return;
    }

    const level = (result.risk_level || "Low").toLowerCase();
    badgeEl.className = `badge ${level}`;
    if (result.suspicious) {
      badgeEl.textContent = `${result.risk_level} Risk • ${result.risk_score}/100`;
      reasonEl.textContent =
        `Possible impersonation of ${result.bank}. Alert recorded on admin dashboard. ` +
        `Do not enter passwords or OTPs.`;
    } else {
      badgeEl.textContent = `Low Risk • ${result.risk_score || 0}/100`;
      reasonEl.textContent = result.reason || "No strong lookalike bank indicators detected.";
    }
  }

  async function getActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs[0] || null;
  }

  function extractHostname(urlStr) {
    try {
      const url = new URL(urlStr);
      if (url.protocol !== "http:" && url.protocol !== "https:") return "";
      return url.hostname.toLowerCase();
    } catch (_e) {
      return "";
    }
  }

  async function runCheck(tab, forceRefresh) {
    if (!tab) {
      renderResult("", null);
      return;
    }
    const hostname = extractHostname(tab.url || "");
    if (!hostname) {
      renderResult("", null);
      return;
    }

    document.getElementById("current-domain").textContent = hostname;
    chrome.runtime.sendMessage(
      { type: "CHECK_DOMAIN", hostname, tabId: tab.id, forceRefresh },
      (result) => {
        if (chrome.runtime.lastError) {
          renderResult(hostname, { offline: true, reason: "Extension service worker unavailable." });
          return;
        }
        renderResult(hostname, result);
      }
    );
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const tab = await getActiveTab();

    // Load configured backend URL
    chrome.storage.local.get(["backendUrl"], (data) => {
      const url = (data.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
      document.getElementById("backend-url").value = url;
      document.getElementById("dashboard-link").href = url;
    });

    if (tab && extractHostname(tab.url || "")) {
      chrome.runtime.sendMessage({ type: "GET_TAB_RESULT", tabId: tab.id }, (cached) => {
        if (cached && cached.domain === extractHostname(tab.url || "")) {
          renderResult(cached.domain, cached);
        } else {
          runCheck(tab, false);
        }
      });
    } else {
      renderResult("", null);
    }

    document.getElementById("btn-recheck").addEventListener("click", () => {
      runCheck(tab, true);
    });

    document.getElementById("toggle-settings").addEventListener("click", () => {
      document.getElementById("settings-panel").classList.toggle("hidden");
    });

    document.getElementById("btn-save-url").addEventListener("click", () => {
      const raw = document.getElementById("backend-url").value.trim().replace(/\/+$/, "");
      if (!raw || !/^https?:\/\//.test(raw)) {
        document.getElementById("save-msg").textContent = "Enter a valid http(s) URL.";
        document.getElementById("save-msg").style.color = "#f87171";
        return;
      }
      chrome.storage.local.set({ backendUrl: raw }, () => {
        document.getElementById("dashboard-link").href = raw;
        document.getElementById("save-msg").textContent = "Saved! Re-checking...";
        document.getElementById("save-msg").style.color = "#34d399";
        runCheck(tab, true);
      });
    });
  });
})();
