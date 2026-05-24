# Gantt Chart Proposal: API Sentinel (FYP)

This Gantt chart outline is designed for a typical 8-month Final Year Project (FYP) cycle, tailored specifically to the components found in **API Sentinel**.

## Phase 1: Planning & Research (Months 1-2)
*   **Literature Review**: Researching API security (OWASP API Top 10), REST/OpenAPI standards, and existing scanner architectures.
*   **Problem Identification**: Defining the gap in current automated security tools for modern APIs.
*   **Requirement Analysis**: Defining functional (scanning, reporting) and non-functional (concurrency, speed) requirements.

## Phase 2: Design & Prototyping (Month 3)
*   **System Architecture**: Designing the interaction between the Django backend and the Python Scan Engine.
*   **Database Schema**: Designing tables for Scans, Vulnerabilities, Reports, and User Profiles (SQLite/PostgreSQL).
*   **UI/UX Design**: Wireframing the dashboard, scan results page, and reporting interface.

## Phase 3: Core Implementation (Months 4-5)
*   **Static Analysis (SAST) Engine**: Developing regex-based detection for secrets, SQLi, and insecure CORS.
*   **Dynamic Scanning (DAST) Engine**: Implementing the logic to probe live endpoints using `requests`.
*   **Concurrency Engine**: Implementing `ThreadPoolExecutor` for high-performance scanning.
*   **Payload Generator**: Building the logic to inject malicious payloads into JSON/Form bodies.

## Phase 4: Advanced Features & Integration (Month 6)
*   **Topology Map**: Developing the Vis.js-powered visual map for API structure.
*   **OSINT & Reconnaissance**: Integrating Wayback Machine and sub-domain discovery features.
*   **Reporting Module**: Automating the generation of executive PDF and JSON reports.
*   **Notification Integration**: Implementing Discord/Slack webhooks for real-time alerts.

## Phase 5: Testing & Optimization (Month 7)
*   **Vulnerability Validation**: Testing the scanner against "vulnerable" targets like Juice Shop or VAmPI.
*   **False Positive Reduction**: Refining regex and detection logic to eliminate noise.
*   **Performance Tuning**: Optimizing connection pooling and connection timeouts.

## Phase 6: Finalization & Documentation (Month 8)
*   **Final Testing & Bug Fixes**: Preparing for the live demo.
*   **Thesis Writing**: Finalizing the technical report and user manual.
*   **Presentation Preparation**: Creating slides and demo recordings.

---

### Suggested Tasks and Durations (Table format for Excel/Project)

| Task ID | Task Description | Start | Duration |
| :--- | :--- | :--- | :--- |
| T1 | Literature Review & Research | Week 1 | 4 Weeks |
| T2 | Requirement Specification | Week 5 | 2 Weeks |
| T3 | System Architecture Design | Week 7 | 3 Weeks |
| T4 | Backend & Database Setup | Week 10 | 2 Weeks |
| T5 | SAST Engine Development | Week 12 | 4 Weeks |
| T6 | DAST Scan Engine Development | Week 16 | 6 Weeks |
| T7 | Concurrency & Performance Optimization | Week 22 | 2 Weeks |
| T8 | Dashboard & Topology Map | Week 24 | 4 Weeks |
| T9 | Report Generation & Notifications | Week 28 | 2 Weeks |
| T10 | System Testing & Validation | Week 30 | 3 Weeks |
| T11 | Final Thesis Documentation | Week 33 | 4 Weeks |
| T12 | Deployment & Final Presentation | Week 37 | 1 Week |
