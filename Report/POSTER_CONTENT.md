# API Sentinel — Poster Content (A1, 594 × 841 mm)

Copy each block directly into a PowerPoint or Canva A1 portrait layout. Suggested grid: 3 columns × 4 rows. Bold panel labels for layout reference; remove them before printing.

---

## TITLE BLOCK (top, spans 3 columns)

```
API SENTINEL
Automated REST API Vulnerability Scanner
(Based on OWASP API Security Top 10 2023)

Bhuwan Baniya  ·  Student ID 2414002  ·  Course 109
BSc (Hons) Computer Science  ·  Supervisor: Ashwon Bajracharya

Faculty of Science and Engineering
School of Mathematics and Computer Science
University of Wolverhampton  ·  May 2026
```

Font: Title in 96 pt sans-serif (Inter, Montserrat, or Roboto); subtitle 36 pt; author line 24 pt.

---

## PANEL 1 — THE PROBLEM (top-left, ~600 × 350 mm region)

**Heading:** Why traditional scanners fail at APIs

```
Modern web applications expose dozens of REST APIs that
hold the data and the business logic. The tools we use to
test them have not caught up.

Existing scanners — OWASP ZAP, Burp Suite, Nikto — were
written for HTML web applications. They miss API-specific
bugs: Broken Object-Level Authorisation (BOLA), JWT
confusion, mass assignment, rate-limit bypass.

The bigger problem is noise. A typical OWASP ZAP scan
returns 30+ findings, most of them false positives.
Engineering teams stop running automated scans because
the signal-to-noise ratio is too low for CI/CD.
```

Use a small chart or three-icon row showing: 30+ findings ⇢ mostly noise ⇢ engineers disable scanning.

---

## PANEL 2 — THE SOLUTION (top-centre)

**Heading:** A zero-false-positive scanner built for APIs

```
API Sentinel is a Django-based DAST + SAST tool that
detects every OWASP API Top 10 (2023) class, applies a
multi-pass verification round to eliminate false positives,
and maps every confirmed finding to a MITRE ATT&CK
technique for SOC interoperability.

The architecture is simple: detection is rule-based,
verification is statistical, and the user interface speaks
both a Django web dashboard and a stand-alone CLI for
CI/CD pipelines.
```

---

## PANEL 3 — ACADEMIC QUESTION (top-right)

**Heading:** Research question

```
Can a scanner achieve the breadth of OWASP API Top 10
coverage while reducing the false-positive rate — the
dominant reason scanners are disabled in CI/CD pipelines
— to zero on confirmed-severity findings?

Answer: yes, by treating verification as the central
engineering problem rather than detection.
```

---

## PANEL 4 — ARCHITECTURE DIAGRAM (centre, spans 2 columns, ~800 × 400 mm)

**Heading:** System architecture

Draw the block diagram below in PowerPoint shapes or as a clean Mermaid PNG export.

```
INPUT LAYER
 ├─ OpenAPI / Swagger spec
 ├─ HAR capture (Burp / ZAP / DevTools)
 ├─ Android APK
 └─ Raw URL + bearer token
       │
       ▼
DISCOVERY ENGINES
 ├─ Certificate transparency (crt.sh)
 ├─ GitHub Code Search
 ├─ Wayback Machine
 ├─ JavaScript / Source-map crawling
 └─ Wordlist fuzzing
       │
       ▼
RECON & CALIBRATION
 ├─ WAF fingerprint (18 vendors)
 ├─ Tech-stack detection
 └─ Baseline 404 calibration
       │
       ▼
SCAN ENGINE  (14 vulnerability checks)
 ├─ BOLA, BFLA, Cross-User BOLA
 ├─ Broken Authentication
 ├─ Injection (SQLi / XSS / CmdInj / NoSQLi)
 ├─ SSRF / XXE / Mass Assignment
 ├─ Rate Limiting / Hidden Parameters
 ├─ JWT Attack Suite (alg=none, RS256→HS256, weak secret)
 └─ GraphQL (introspection, alias batching, depth)
       │
       ▼
ZERO-FP VERIFICATION ROUND
 ├─ Re-test every positive finding
 ├─ Confidence score 0–100
 └─ Drop anything below threshold (default 70)
       │
       ▼
MITRE ATT&CK MAPPING & OUTPUT
 ├─ Web dashboard (live threat map + heatmap)
 ├─ Global threat intel (CISA KEV)
 ├─ CLI (--fail-on critical → exit code 3)
 └─ Export: PDF, SARIF, JSON
```

Colour-code the boxes: input = blue, recon = purple, scan = orange, verification = green, output = teal. Arrows in white. Background dark to match the dashboard theme.

---

## PANEL 5 — KEY CONTRIBUTIONS (centre-left)

**Heading:** What's novel about this project

```
1. Multi-pass verification round + confidence scoring (0–100)
   drives the false-positive rate to zero on confirmed findings.

2. Adaptive WAF evasion against 18 enterprise vendors
   (Cloudflare, AWS WAF, Akamai, Imperva, F5, ModSecurity, …).

3. Attack-surface discovery via certificate-transparency
   mining, GitHub Code Search, Android APK string extraction,
   and HAR capture replay.

4. MITRE ATT&CK technique mapping with a live SOC-style
   heatmap, plus a global threat-intelligence dashboard
   fed by the CISA Known Exploited Vulnerabilities catalogue.

5. JWT attack engine (alg=none, RS256→HS256 confusion,
   weak HMAC dictionary) implemented entirely on top of the
   Python standard library — no PyJWT, no cryptography
   package, no third-party dependency on the crypto path.
```

---

## PANEL 6 — KEY EVIDENCE (centre-right)

**Heading:** By the numbers

Use a 6-tile metrics block, each tile a different colour:

```
┌────────────────┐ ┌────────────────┐ ┌────────────────┐
│   16 modules   │ │  179 tests     │ │  18 WAFs       │
│   hand-built   │ │  all passing   │ │  fingerprinted │
└────────────────┘ └────────────────┘ └────────────────┘
┌────────────────┐ ┌────────────────┐ ┌────────────────┐
│  14 checks     │ │  4 profiles    │ │   0 FPs        │
│  OWASP Top 10  │ │ passive→deep   │ │ confirmed-sev  │
└────────────────┘ └────────────────┘ └────────────────┘
```

Numbers in 72 pt bold, label below in 18 pt.

---

## PANEL 7 — SCREENSHOT (bottom, spans 2 columns)

**Heading:** The dashboard in action

Use **one** screenshot — the highest-impact option is the **Live Threat Map**: world map with severity-coloured pulse markers, KPI strip across the top, live event feed on the right showing scan-started / finding / WAF-detected / scan-completed events streaming in. Add a small caption underneath:

```
Figure 1 — Live Threat Map during an active scan against a deliberately-vulnerable
target. The SSE event feed streams every finding in real time; the MITRE ATT&CK
heatmap (inset, top-right of the parent dashboard) aggregates by technique.
```

Alternative single screenshot: the report-detail page with a confirmed finding visible — Critical severity chip, CVSS 9.8, MITRE T1078.004 chip, Confidence 95, OWASP API1:2023, plus evidence and three-language remediation tabs.

---

## PANEL 8 — CONCLUSION & FUTURE WORK (bottom-right)

**Heading:** Conclusion

```
A zero-false-positive design is achievable for API
scanners. The verification round, the confidence
ladder, and the strict per-check validation logic
together produce reports where every surviving
finding is real.

Future work: AI-assisted remediation suggestions,
HTTP proxy mode (record-and-attack), GitHub Action
template for automatic PR scanning, distributed
scanning with Celery + Redis.
```

---

## REFERENCES (bottom strip, full width, 9 pt italic)

```
[1]  OWASP Foundation (2023). OWASP API Security Top 10 — 2023 Edition.
[2]  MITRE (2024). ATT&CK for Enterprise, Version 15.
[3]  Atlidakis, V. et al. (2019). RESTler: Stateful REST API Fuzzing. ICSE '19.
[4]  Corradini, D. et al. (2022). RestTestGen. ICST '22.
[5]  CISA (2024). Known Exploited Vulnerabilities Catalog.
[6]  BCS (2023). Code of Conduct for BCS Members.
```

---

## VISUAL STYLE GUIDE

- **Background colour:** dark navy (`#0d1117`) or pure black for high-contrast print.
- **Accent colour:** electric blue (`#00d2ff`) for headings, MITRE chips, links.
- **Severity colours:** Critical `#f85149`, High `#f0ad4e`, Medium `#58a6ff`, Low `#8b949e`.
- **Title font:** Inter Bold, Montserrat Bold, or Roboto Bold.
- **Body font:** Inter Regular or Source Sans Pro.
- **Code blocks:** Consolas or JetBrains Mono in light grey on darker background.
- **Logos:** University of Wolverhampton logo top-left of the title block. BCS-accredited logo bottom-right of the references strip.
- **Print at A1 (594 × 841 mm)** at 300 DPI minimum if printing physically. Export to PDF for digital submission.
- **Margins:** 25 mm all sides minimum to avoid trim loss on physical printing.

---

## EXPORT CHECKLIST

- [ ] Title block correct (your name, ID, course, supervisor)
- [ ] All six metric tiles populated with real numbers
- [ ] Architecture diagram readable from 1.5 metres away
- [ ] One large screenshot, captioned, high resolution (no scaling artefacts)
- [ ] References strip at the bottom, 5–6 items, Harvard short form
- [ ] University logo present
- [ ] BCS-accredited logo present (optional but recommended)
- [ ] Export as **A1 PDF, vector** for both screen and print
- [ ] File name: `apisentinel_poster_2414002.pdf`

---

**End of Poster content.** Drop this straight into PowerPoint slide-master → A1 portrait, paste each panel block into a text box, add the architecture diagram as shapes, drop in the one screenshot, export to PDF. Realistic time-budget: 90 minutes if you already have the screenshots ready.
