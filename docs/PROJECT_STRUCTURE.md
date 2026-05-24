# Project Structure — Design Rationale

This document explains *why* the API Sentinel codebase is laid out the way it
is. It complements the file listing in `README.md` with the reasoning behind
each design decision.

## 1. Two top-level packages: `api_sentinel/` and `scanner/`

API Sentinel follows the standard Django convention of separating the
**project** (config, URL root, ASGI/WSGI entrypoints) from the **application**
(business logic, models, views, templates).

| Package | Responsibility |
|---------|----------------|
| `api_sentinel/` | Project-level concerns — settings, root URLconf, deployment entry points. Stable; rarely touched. |
| `scanner/` | The actual application — every scanning module, model, template, and test lives here. |

This separation means the project can be re-mounted as a sub-application
inside a larger Django site without rewriting any scanner code, and it keeps
deployment concerns away from feature code.

## 2. Inside `scanner/` — single-file-per-concern

Each scanning concern is its own module. This was a deliberate departure from
the original Milestone 3 monolithic design, made after the supervisor flagged
that a single 5,000-line `scanner.py` would be unreviewable.

| Module | Single responsibility |
|--------|-----------------------|
| `scan_engine.py` | Orchestrates a scan against the OWASP API Top 10 (2023) |
| `verification.py` | Re-runs every finding through a zero-false-positive verification round |
| `mitre.py` | Maps findings to MITRE ATT&CK techniques |
| `discovery.py` | Subdomain enumeration via certificate-transparency |
| `github_recon.py` | Searches public GitHub for leaked endpoints |
| `har_import.py` | Parses HAR files from Burp / ZAP / Chrome DevTools |
| `apk_import.py` | Extracts endpoints from Android APK files |
| `jwt_attacks.py` | JWT alg-confusion and JWK-swap attack engine |
| `waf.py` | WAF detection by response fingerprinting + encoding evasion |
| `sast_engine.py` | Lightweight static analysis (regex + AST) |
| `live_events.py` | Pub/sub backbone for the live threat-map UI |
| `cli.py` | Command-line interface (`api-sentinel scan ...`) |
| `profiles.py` | Scan profile presets (passive, quick, standard, deep) |
| `payload_generator.py` | Library of attack payloads |
| `remediation.py` | Maps each finding to a remediation paragraph |
| `updater.py` | Pulls the latest CISA KEV catalogue |

This is a textbook application of the **Single Responsibility Principle**
(Martin, 2003) and makes each module independently unit-testable.

## 3. Tests in `scanner/tests/`, not at module level

All 179 unit tests live under `scanner/tests/`, with one test file per
production module. The naming convention is `test_<module>.py`. This means a
developer can run only the tests for the module they are working on:

```bash
python -m unittest scanner.tests.test_verification
```

No tests live at the project root — those that were there during development
have been moved into the proper hierarchy.

## 4. Sample API specs in `samples/`, not in the source tree

Vulnerable sample specs (Damn Vulnerable Web Services, OWASP Juice Shop,
VAmPI) live in a dedicated `samples/` folder, separate from the source code.
This keeps the scanner repo focused on its own code and prevents the test
corpus from being mistaken for production data.

## 5. Documentation in `docs/`

Anything that is *about* the project rather than *part of* the project lives
in `docs/` — the change history, presentation material, the original prose
README, and this design-rationale document.

## 6. Configuration via `.env` (twelve-factor)

Configuration is loaded from a `.env` file at the project root, never
hard-coded. `.env` is git-ignored; `.env.example` ships in the repo as a
template. This follows the twelve-factor configuration guideline
(twelve-factor.net §III) and keeps secrets out of version control.

## 7. What is *not* in this repo

The following are excluded by `.gitignore` and must be regenerated locally:

- `venv/` — recreate with `python -m venv venv && pip install -r requirements.txt`
- `db.sqlite3` — recreate with `python manage.py migrate`
- `__pycache__/`, `*.pyc` — recreated by Python at runtime
- `.env` — copy from `.env.example` and fill in your own values

## 8. What changed since Milestone 3

| Concern | Milestone 3 design | Final design | Why |
|---------|-------------------|--------------|-----|
| Module count | 4 subsystems in one file | 24 modules across `scanner/` | Single Responsibility |
| Verification | Not present | Dedicated `verification.py` zero-FP round | Supervisor feedback on noise |
| MITRE mapping | Not present | Full `mitre.py` with ATT&CK technique catalogue | Industry alignment |
| Test suite | 16 tests | 179 tests, one file per module | Refactoring confidence |
| Configuration | Hard-coded | `.env` + `python-dotenv` | Twelve-factor compliance |
| Tests location | Mixed | `scanner/tests/` only | Discoverability |
