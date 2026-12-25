(async function () {
  // Only the hostname is sent. Do not collect page text, form fields, passwords,
  // OTPs, account numbers, cookies, or other customer information.
  const domain = window.location.hostname;
  if (!domain) return;

  try {
    const response = await fetch("http://127.0.0.1:5000/api/check", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({domain})
    });
    if (!response.ok) return;
    const result = await response.json();
    if (!result.suspicious) return;

    const banner = document.createElement("div");
    banner.setAttribute("role", "alert");
    banner.textContent =
      `SECURITY WARNING: This website may be impersonating ${result.bank}. ` +
      `Risk level: ${result.risk_level}. Do not enter passwords, OTPs, or banking details.`;
    Object.assign(banner.style, {
      position: "fixed", top: "0", left: "0", right: "0",
      zIndex: "2147483647", padding: "16px",
      background: "#8b0000", color: "#fff", fontSize: "16px",
      fontWeight: "bold", textAlign: "center",
      boxShadow: "0 2px 8px rgba(0,0,0,.4)"
    });
    document.documentElement.appendChild(banner);
  } catch (error) {
    // Backend may be offline. Do not interrupt the website.
    console.warn("Bank warning service unavailable.");
  }
})();
