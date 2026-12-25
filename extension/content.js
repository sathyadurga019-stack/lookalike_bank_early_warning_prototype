/* BankSec Early Warning - Content Script (Hostname-Only Monitor)
 *
 * STRICT PRIVACY:
 * - Reads ONLY window.location.hostname.
 * - NEVER reads passwords, OTPs, form fields, cookies, DOM content, URL paths, or user identity.
 * - Never blocks legitimate websites automatically.
 */

(function () {
  "use strict";

  // Only inspect top-level document
  if (window !== window.top) return;

  const hostname = (window.location.hostname || "").trim().toLowerCase();
  if (!hostname) return;

  const HOST_ID = "banksec-early-warning-host";

  function removeExistingWarning() {
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();
  }

  function showWarningOverlay(result) {
    removeExistingWarning();

    const host = document.createElement("div");
    host.id = HOST_ID;
    host.setAttribute("role", "alertdialog");
    host.setAttribute("aria-live", "assertive");
    host.setAttribute("aria-label", "Lookalike Bank Domain Security Warning");

    // Shadow DOM isolates warning styles from the visited page's CSS
    const shadow = host.attachShadow({ mode: "closed" });

    const isHigh = result.risk_level === "High";
    const bgHeader = isHigh ? "#7f1d1d" : "#78350f";
    const accent = isHigh ? "#ef4444" : "#f59e0b";
    const bankLabel = result.bank && result.bank !== "Unknown" ? result.bank : "an official bank website";
    const officialHint = result.matched_official_domain
      ? `Official domain on record: ${result.matched_official_domain}`
      : "Verify the bank's official domain independently before signing in.";

    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial;
        position: fixed !important;
        top: 0 !important;
        left: 0 !important;
        right: 0 !important;
        z-index: 2147483647 !important;
        font-family: "Segoe UI", system-ui, -apple-system, sans-serif !important;
      }
      .banner {
        background: ${bgHeader};
        color: #ffffff;
        border-bottom: 4px solid ${accent};
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
        padding: 18px 22px;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        font-size: 14px;
        line-height: 1.45;
      }
      .content {
        max-width: 920px;
      }
      .title {
        font-size: 17px;
        font-weight: 800;
        letter-spacing: 0.02em;
        margin: 0 0 6px 0;
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .pill {
        display: inline-block;
        background: ${accent};
        color: #0b1120;
        font-size: 11px;
        font-weight: 800;
        text-transform: uppercase;
        padding: 2px 8px;
        border-radius: 999px;
      }
      .msg {
        margin: 3px 0;
        color: #fef2f2;
      }
      .meta {
        margin-top: 6px;
        font-size: 12px;
        color: #fecaca;
        font-family: Consolas, Menlo, monospace;
      }
      .actions {
        display: flex;
        gap: 10px;
        align-items: center;
        flex-shrink: 0;
      }
      button {
        border: none;
        border-radius: 6px;
        padding: 9px 14px;
        font-size: 13px;
        font-weight: 700;
        cursor: pointer;
      }
      .btn-leave {
        background: #ffffff;
        color: #7f1d1d;
      }
      .btn-dismiss {
        background: rgba(255, 255, 255, 0.16);
        color: #ffffff;
        border: 1px solid rgba(255, 255, 255, 0.35);
      }
    `;

    const banner = document.createElement("div");
    banner.className = "banner";

    const content = document.createElement("div");
    content.className = "content";

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = "SECURITY WARNING! ";
    const pill = document.createElement("span");
    pill.className = "pill";
    pill.textContent = `${result.risk_level} Risk • ${result.risk_score}/100`;
    title.appendChild(pill);

    const p1 = document.createElement("p");
    p1.className = "msg";
    p1.textContent = `This website may be impersonating an official bank website (${bankLabel}).`;

    const p2 = document.createElement("p");
    p2.className = "msg";
    p2.style.fontWeight = "700";
    p2.textContent = "Do not enter your banking credentials, passwords, or OTPs.";

    const p3 = document.createElement("p");
    p3.className = "msg";
    p3.textContent = "Please verify the official bank website before continuing.";

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = `Checked hostname: ${result.domain} | ${officialHint}`;

    content.append(title, p1, p2, p3, meta);

    const actions = document.createElement("div");
    actions.className = "actions";

    const leaveBtn = document.createElement("button");
    leaveBtn.className = "btn-leave";
    leaveBtn.type = "button";
    leaveBtn.textContent = "Go Back Safely";
    leaveBtn.addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "btn-dismiss";
    dismissBtn.type = "button";
    dismissBtn.textContent = "Dismiss Warning";
    dismissBtn.addEventListener("click", removeExistingWarning);

    actions.append(leaveBtn, dismissBtn);
    banner.append(content, actions);
    shadow.append(style, banner);

    document.documentElement.appendChild(host);
  }

  try {
    chrome.runtime.sendMessage(
      { type: "CHECK_DOMAIN", hostname },
      (result) => {
        if (chrome.runtime.lastError || !result) return;
        if (result.suspicious) {
          showWarningOverlay(result);
        }
      }
    );
  } catch (_e) {
    // Extension context invalidated during reload; never break host webpage
  }
})();
