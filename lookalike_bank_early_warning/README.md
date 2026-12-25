# Early Warning System for Lookalike Bank Domains — Prototype

## What this prototype does
- Browser extension sends only the visited hostname to a local Flask backend.
- Backend compares it with a small configured list of official bank domains.
- If the heuristic risk score crosses the threshold, the extension warns the visitor.
- The backend stores an alert in SQLite.
- The admin dashboard displays alerts and lets an administrator update investigation status.

## 1. Install Python packages
Open a terminal in this project folder:

```bash
python -m venv venv
```

Windows:
```bash
venv\\Scripts\\activate
```

macOS/Linux:
```bash
source venv/bin/activate
```

Then:
```bash
pip install -r requirements.txt
```

## 2. Start the backend
```bash
python app.py
```
Keep the terminal open. The backend runs at `http://127.0.0.1:5000`.

## 3. Open the admin dashboard
Open this address in your browser:
`http://127.0.0.1:5000`

## 4. Install the browser extension for testing
- Open the browser's Extensions page.
- Turn on Developer mode.
- Choose "Load unpacked".
- Select the `extension` folder in this project.
- Visit a test domain and check whether an alert appears in the dashboard.

For Chromium browsers, the extension uses Manifest V3. Firefox may need manifest/API adjustments.

## 5. Test the backend without visiting a website
In a terminal, run:

```bash
curl -X POST http://127.0.0.1:5000/api/check ^
  -H "Content-Type: application/json" ^
  -d "{\\"domain\\":\\"sbi-login-example.test\\"}"
```

On PowerShell, use one line:
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/check -ContentType "application/json" -Body '{"domain":"sbi-login-example.test"}'
```

Then refresh the dashboard.

## Important limitations and safety
- This is a college/demo prototype, not a production bank security system.
- The similarity score is heuristic and can produce false positives/negatives. A suspicious score does not prove fraud.
- The included bank-domain list is illustrative. Verify official domains from each bank before using them.
- The extension warns based on domain analysis; it does not know whether the visitor entered credentials or completed a transaction.
- This prototype does not freeze transactions, access customer accounts, or identify customers.
- No email is sent in this starter version. Email notification can be added after an authorized bank contact and SMTP/service configuration are provided.
- The demo dashboard has no login. Before any real deployment, add strong authentication, MFA, role-based access, HTTPS, audit logs, rate limiting, input validation, secure secrets, and strict CORS/extension-origin restrictions.
- Do not deploy Flask's debug server publicly.
