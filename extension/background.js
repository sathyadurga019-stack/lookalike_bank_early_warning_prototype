/* BankSec Early Warning - Manifest V3 Background Service Worker
 *
 * PRIVACY GUARANTEE:
 * Only the hostname (e.g., "sbi-login-example.test") is sent to the backend.
 * Never collects passwords, OTPs, form contents, cookies, paths, queries, or identity.
 */

const DEFAULT_BACKEND_URL = "http://127.0.0.1:5000";
const CHECK_CACHE_MS = 15000; // Short cache prevents rapid duplicate frame pings
const recentChecks = new Map();

async function getBackendUrl() {
  try {
    const data = await chrome.storage.local.get(["backendUrl"]);
    const raw = (data.backendUrl || DEFAULT_BACKEND_URL).trim().replace(/\/+$/, "");
    return raw || DEFAULT_BACKEND_URL;
  } catch (_e) {
    return DEFAULT_BACKEND_URL;
  }
}

function updateBadge(tabId, result) {
  if (typeof tabId !== "number" || tabId < 0) return;

  if (!result || result.offline) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  if (result.suspicious && result.risk_level === "High") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#dc2626" });
  } else if (result.suspicious && result.risk_level === "Medium") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#d97706" });
  } else if (result.is_official) {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#059669" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

async function checkHostnameWithBackend(rawHostname, forceRefresh = false) {
  const hostname = String(rawHostname || "").trim().toLowerCase();
  if (!hostname) {
    return { valid: false, suspicious: false, risk_level: "Low", reason: "No hostname available." };
  }

  // Skip local loopback hostnames so the admin dashboard itself is never flagged
  if (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "0.0.0.0") {
    return {
      domain: hostname,
      valid: true,
      is_official: false,
      suspicious: false,
      risk_score: 0,
      risk_level: "Low",
      bank: "Unknown",
      reason: "Localhost development address skipped.",
    };
  }

  const now = Date.now();
  const cached = recentChecks.get(hostname);
  if (!forceRefresh && cached && now - cached.ts < CHECK_CACHE_MS) {
    return cached.result;
  }

  const backendUrl = await getBackendUrl();
  try {
    const response = await fetch(`${backendUrl}/api/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hostname,
        source: "Browser Extension",
      }),
    });

    if (!response.ok) {
      return {
        domain: hostname,
        offline: true,
        suspicious: false,
        risk_level: "Low",
        reason: `Backend returned HTTP ${response.status}`,
      };
    }

    const result = await response.json();
    result.checkedAt = new Date().toISOString();
    recentChecks.set(hostname, { ts: now, result });
    return result;
  } catch (_err) {
    return {
      domain: hostname,
      offline: true,
      suspicious: false,
      risk_level: "Low",
      reason: "Early warning backend is unreachable (offline).",
    };
  }
}

async function saveTabResult(tabId, result) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    const key = `tab_${tabId}`;
    await chrome.storage.session.set({ [key]: result });
  } catch (_e) {
    // Fallback if session storage unavailable
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return false;

  if (message.type === "CHECK_DOMAIN") {
    const tabId = sender.tab ? sender.tab.id : message.tabId;
    checkHostnameWithBackend(message.hostname, Boolean(message.forceRefresh)).then(async (result) => {
      await saveTabResult(tabId, result);
      updateBadge(tabId, result);
      sendResponse(result);
    });
    return true; // keep channel open for async response
  }

  if (message.type === "GET_TAB_RESULT") {
    const tabId = message.tabId;
    const key = `tab_${tabId}`;
    chrome.storage.session
      .get([key])
      .then((data) => sendResponse(data[key] || null))
      .catch(() => sendResponse(null));
    return true;
  }

  if (message.type === "GET_BACKEND_URL") {
    getBackendUrl().then((url) => sendResponse({ backendUrl: url }));
    return true;
  }

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  try {
    chrome.storage.session.remove(`tab_${tabId}`);
  } catch (_e) {
    // ignore
  }
});
