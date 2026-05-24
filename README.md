# API Sentinel

**Automated REST API Vulnerability Scanner with Zero-False-Positive Verification**

Based on the OWASP API Security Top 10 (2023) and mapped to the MITRE ATT&CK
Enterprise framework.

Final-Year Project, BSc (Hons) Computer Science — University of Wolverhampton.
Author: Bhuwan Baniya (Student ID 2414002). Supervisor: Mr Ashwon Bajracharya.

---

## Overview

API Sentinel is a Python/Django application that combines four independent
attack-surface-discovery engines with a Scrum-developed scan engine, a
zero-false-positive verification round, a MITRE ATT&CK mapper, a JWT attack
engine, a WAF detection / evasion module, and a browser-based dashboard with a
live threat map. The 24-module codebase is backed by 179 passing unit tests.

```
                +-----------------------+
                |   Web UI / CLI        |
                +-----------+-----------+
                            |
   +-----------+   +--------v---------+   +-----------------+
   | Discovery |-->|  Scan engine     |-->| Verification    |
   | suite     |   |  (OWASP 10 + JWT |   | round           |
   |           |   |   + WAF + SAST)  |   | (zero-FP)       |
   +-----------+   +--------+---------+   +--------+--------+
                            |                      |
                   +--------v---------+   +--------v--------+
                   | MITRE ATT&CK     |   | Report / live   |
                   | mapper           |   | threat map      |
                   +------------------+   +-----------------+
```

---

## Quick start

```bash
# 1.  Clone and set up a virtual environment
git clone <repo-url> api_sentinel
cd api_sentinel
python -m venv venv
source venv/bin/activate         # Windows:  venv\Scripts\activate

# 2.  Install dependencies
pip install -r requirements.txt

# 3.  Copy the environment template and fill in your own values
cp .env.example .env
# edit .env (Gmail app password, DB credentials)

# 4.  Apply database migrations
python manage.py migrate

# 5.  Run the web UI
python manage.py runserver
#       -> http://127.0.0.1:8000/

# 6.  Run a scan from the CLI
python -m scanner.cli scan --target https://api.example.com --profile standard
```

---

## Project structure

```
API_sentinel-main/
|-- api_sentinel/           Django project (settings, root URLconf, WSGI/ASGI)
|-- scanner/                Main application — 24 Python modules
|   |-- scan_engine.py        Orchestrates a scan (OWASP API Top 10)
|   |-- verification.py       Zero-false-positive verification round
|   |-- mitre.py              MITRE ATT&CK technique mapping
|   |-- discovery.py          Subdomain + cert-transparency discovery
|   |-- github_recon.py       GitHub Code Search for leaked endpoints
|   |-- har_import.py         HAR file parser (Burp / ZAP / DevTools)
|   |-- apk_import.py         Android APK endpoint extraction
|   |-- jwt_attacks.py        JWT attack engine (alg confusion, JWK swap)
|   |-- waf.py                WAF detection + evasion
|   |-- sast_engine.py        Static analysis (regex + AST)
|   |-- live_events.py        Live threat-map pub/sub
|   |-- cli.py                Command-line interface
|   |-- profiles.py           Scan profiles (passive / quick / standard / deep)
|   |-- payload_generator.py  Attack payload library
|   |-- remediation.py        Remediation guidance
|   |-- updater.py            CISA KEV catalogue updater
|   |-- views.py              Django HTTP views
|   |-- forms.py              Django form definitions
|   |-- models.py             Django ORM models
|   |-- admin.py              Django admin registrations
|   |-- urls.py               App URL routes
|   |-- apps.py               Django app config
|   |-- templates/            HTML templates (dashboard, reports, auth)
|   |-- static/               CSS / JS / images
|   |-- migrations/           Django database migrations
|   `-- tests/                179-test unit-test suite
|-- samples/                 Sample API specs for benchmarking
|   |-- dvws.yaml               Damn Vulnerable Web Services
|   |-- juice_shop_swagger.yml  OWASP Juice Shop
|   |-- full_juice_shop.yml     Juice Shop (full spec)
|   |-- vampi.json              Vulnerable API (VAmPI)
|   `-- victim_server.py        Local test target server
|-- docs/                    Project documentation
|   |-- CHANGELOG.md
|   |-- PROJECT_STRUCTURE.md
|   |-- old_README.md
|   `-- presentation_content.md
|-- .env.example             Environment template (copy to .env)
|-- .gitignore               Git ignore rules
|-- docker-compose.yml       Optional containerised setup
|-- manage.py                Django entry point
|-- requirements.txt         Python dependencies
`-- setup.py                 pip-installable packaging
```

---

## Testing

```bash
# Run the full unit-test suite
python -m unittest discover scanner/tests

# Expected result:
#   Ran 179 tests in <1s
#   OK
```

The test suite covers every module: SAST regex behaviour, scan-engine helpers
(URL building, dynamic-key stripping, mock parameter generation),
zero-FP verification (Luhn check, fake-data filters, statistical timing),
MITRE mapping (overrides, fallback, heatmap aggregation), HAR import (parse,
merge, error handling), scan profiles, discovery (apex extraction, host
exclusions), JWT attacks (parse, craft, JWK-to-PEM conversion), CLI argument
parser, WAF detection (catalogue, signature matching, encoding moves, throttle
behaviour), APK extraction, GitHub recon, and live-event pub/sub.

> Note: if you see "Ran 164 tests" with one import error, you are missing
> `pyyaml` in your virtual environment. Run `pip install pyyaml` (it is
> already declared in `requirements.txt`) and the full 179 tests will run.

---

## Documentation

See `docs/` for change history, presentation material, the original README, and
the architectural design rationale in `PROJECT_STRUCTURE.md`. The full
dissertation is in the project's `Report/` folder (separate from the source
tree).

---

## License

This project was developed as a final-year university dissertation and is
provided for academic and educational purposes.
