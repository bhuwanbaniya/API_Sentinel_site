# API Sentinel — User Guide

Automated REST API Vulnerability Scanner (Based on the OWASP API Security Top 10 — 2023 Edition)

Author: Bhuwan Baniya (Student ID 2414002) · Supervisor: Mr Ashwon Bajracharya · University of Wolverhampton · Module 109 · May 2026

---

## 1. What is API Sentinel?

API Sentinel is a web-based and command-line scanner that finds vulnerabilities in REST APIs. It accepts an OpenAPI/Swagger specification, a HAR capture, an Android APK, or a raw target URL, and runs the OWASP API Security Top 10 (2023) checks against every endpoint it discovers. Every detected finding is re-tested by a verification round and given a confidence score — anything below the configured threshold (default 70) is dropped before it ever reaches your report. The result is a small number of high-confidence findings rather than a long list of noise.

This document is the user manual referenced in the Final Report (Appendix D). It is intended for examiners and end users with basic technical familiarity but no prior scanner experience.

---

## 2. Prerequisites

- Python 3.13 (3.10 and later also work)
- Git
- A Gmail (or other SMTP) account if you want password-reset and webhook emails to actually arrive — Gmail requires an app-specific password
- Docker (optional, only needed for the production-grade MySQL deployment)
- A modern desktop browser — the UI is best viewed at 1280 px wide or above

---

## 3. Installation (local development)

```
git clone <repository-url> API_sentinel-main
cd API_sentinel-main
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux
pip install -r requirements.txt
copy .env.example .env         # Windows  (cp on macOS/Linux)
# edit .env and fill in the SMTP placeholders
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open http://127.0.0.1:8000/ in your browser.

---

## 4. Configuration — the `.env` file

```
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USE_TLS=True
EMAIL_HOST_USER=your_email@example.com
EMAIL_HOST_PASSWORD=your_app_password_here

DB_NAME=api_sentinel_db
DB_USER=root
DB_PASSWORD=
DB_HOST=localhost
DB_PORT=3306
```

To generate a Gmail app password: enable 2-Step Verification on your Google account, then visit https://myaccount.google.com/apppasswords and create one for "Mail / Other (API Sentinel)". Use the 16-character string Google gives you as `EMAIL_HOST_PASSWORD`.

---

## 5. Account registration and 2FA

1. Open http://127.0.0.1:8000/accounts/register/, fill in username, email and password, then Sign Up.
2. After login you land on the Dashboard.
3. Open Settings → Enable 2FA. The page renders a QR code.
4. Scan the QR code in Microsoft Authenticator (or any RFC 6238 TOTP app).
5. Enter the 6-digit code shown in the app to confirm enrolment.
6. From the next login onward you will be prompted for the TOTP code after entering your password.

---

## 6. Forgot Password — the recovery flow

1. Click "Forgot Password?" on the login page.
2. Enter your registered email and submit.
3. A reset link is emailed to you via SMTP. The link is signed with your current password hash and last-login timestamp — so any change to your account immediately invalidates the link.
4. Click the link, choose a new password twice, submit.
5. You are redirected to the login page; sign in with the new password.

---

## 7. Running your first scan

From the Dashboard, click "New Scan". You have four input options:

- **URL** — enter a target URL plus an optional bearer token.
- **OpenAPI / Swagger specification** — upload a `.yaml` or `.json` file (v2 or v3).
- **HAR capture** — upload a HAR file exported from Burp, ZAP or Chrome DevTools.
- **APK file** — upload an Android APK; the scanner extracts URL strings from `res/raw`, `assets`, and optionally decompiled source (if `jadx` is on PATH).

Pick a profile:

- **passive** — read-only, no payload injection
- **quick** — fast, lightweight active checks
- **standard** — default
- **deep** — full checks plus discovery (crt.sh, GitHub Code Search)

Click "Start Scan". You will be taken to the live progress page. When the scan completes you are redirected to the Report Detail page.

---

## 8. Reading the report

The Report Detail page shows:

- A header summary: counts of findings by severity (Critical / High / Medium / Low / Info)
- A MITRE ATT&CK heatmap, with each cell coloured by the count of confirmed findings per tactic/technique
- The full list of findings, each row carrying chips for severity, CVSS score, OWASP API category, MITRE technique, and verifier confidence
- A purple circular-arrow **Re-scan** button in the top-right toolbar — click it to re-run the same target with the same profile

Click any finding to open the **Investigate** page (Section 9 below).

---

## 9. The Investigate page (single-finding deep dive)

For one selected finding you see:

- The full description and evidence excerpt
- A reproduction `curl` command (DAST) or file location (SAST)
- Numbered verification steps
- The MITRE ATT&CK technique chip (clickable, opens the ATT&CK Navigator)
- The remediation paragraph for that finding name
- Up to five related findings on the same endpoint or with the same severity — click any one to jump to its Investigate page

This page is designed for the triage workflow of a security analyst.

---

## 10. Exporting reports

From the Report Detail page:

- **Download PDF** — full report, every finding with evidence and remediation, generated with `fpdf`.
- **Executive PDF** — one-page summary, KPIs only, suitable for non-technical stakeholders.
- **Download SARIF** — SARIF 2.1 export for GitHub Code Scanning ingestion (Microsoft, 2023).

---

## 11. Scheduled scans

From the Scan History page, find any past report and click the clock icon to "promote" it to a recurring scan. Enter a standard five-field cron string (e.g. `0 6 * * *` for daily at 06:00). The scheduler will re-run the same target with the same profile at the cadence specified, and every completion triggers your configured webhook.

Examples:
- `0 6 * * *` — nightly at 06:00
- `0 */2 * * *` — every two hours
- `0 0 * * 1` — every Monday at midnight

---

## 12. Webhook configuration (Slack / Discord / Email)

Open Settings → Profile. Fill in any of:
- Slack incoming webhook URL
- Discord webhook URL
- Email alert address

Click "Save". Click "Send test notification" to verify each channel.

Every completed scan (manual or scheduled) will now dispatch a notification to all configured channels, listing the target, scan profile, and finding counts by severity.

---

## 13. Production deployment (Docker)

```
docker compose up -d
```

This brings up the Django application and a containerised MySQL 8 instance using the bundled `docker-compose.yml`. The application is exposed on port 8000.

Before going to production:
- Set `DEBUG=False` in `settings.py`
- Rotate all secrets (`.env`)
- Set up HTTPS (Let's Encrypt is recommended)
- Confirm log retention policy
- Ensure any local backup folders (e.g. `_archive_TO_DELETE/`) are excluded from your build context

---

## 14. CLI usage (CI/CD integration)

```
api-sentinel scan --url https://api.example.com --profile standard --fail-on critical
api-sentinel scan --spec openapi.yaml --token "Bearer ..."  --output report.json
api-sentinel discover --domain example.com
api-sentinel profiles
api-sentinel version
```

Exit codes:
- `0` — success, no critical findings
- `1` — transient error (network, timeout)
- `2` — invalid input
- `3` — critical finding present (only if `--fail-on critical` is set)

Use this exit-code contract in your GitHub Actions or GitLab CI workflow to fail the build when a new critical finding appears.

---

## 15. Troubleshooting

- **Login refused after 2FA** — make sure your authenticator app's clock is synced; TOTP is time-sensitive within a 30-second window.
- **Forgot-Password email never arrives** — check your `.env` SMTP values; Gmail requires an app-specific password, not your account password. Inspect the Django runserver console for SMTP errors.
- **Scan stuck at 0%** — check that the target URL is reachable from your machine; the scanner respects a hard "never enumerate" list that blocks localhost and major cloud-provider apex domains.
- **Docker MySQL container fails to start** — ensure port 3306 is not already in use; `docker compose down` then `docker compose up -d`.
- **All checks report "skipped"** — your `.env` might be missing; copy `.env.example` to `.env` and fill in the SMTP placeholders.

---

## 16. Legal and ethical note

API Sentinel is an active vulnerability scanner. Run it only against APIs you own or have written permission to test. Running it against third-party APIs without authorisation breaches the Computer Misuse Act 1990 (UK) and equivalent legislation worldwide.

---

*End of user guide.*
