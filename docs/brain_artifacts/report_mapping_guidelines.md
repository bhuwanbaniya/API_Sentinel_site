# Report Mapping: API Sentinel vs. FYP Handbook

This guide maps your **API Sentinel** project to the sections required by your **FYP Final Report Template**. Use this as a blueprint for your writing.

## 5. Introduction
### 5.1 Project Briefing
*   **Problem Domain**: The rapid shift to microservices and cloud-native applications has made APIs the #1 attack vector. Security tools are often manual or slow.
*   **The Solution**: API Sentinel provides an automated, dynamic, and concurrent scanning engine that performs both SAST and DAST to secure modern APIs.
### 5.1.2 AI Aspects (Future Scope)
*   **Note**: As your project currently uses Regex-based engines, you should list AI in the **"Future Scope"** or as a **"Planned Enhancement"**.
*   **AI Aspect**: Natural Language Processing (NLP) / LLMs.
*   **Address**: Using LLMs to auto-generate code remediation (fixes) based on scan results.

## 5.2 Aims & 5.3 Objectives
*   **Aim**: To develop an automated and high-performance API vulnerability scanning platform to identify critical security flaws in real-time.
*   **Objective 1**: Implement a Static Analysis (SAST) engine to detect hardcoded secrets and insecure coding patterns.
*   **Objective 2**: Develop a Dynamic Analysis (DAST) engine to probe live API endpoints for OWASP Top 10 vulnerabilities (SQLi, BOLA, etc.).
*   **Objective 3**: Design a high-concurrency architecture using `ThreadPoolExecutor` to minimize scan duration.

## 5.4 Artefact (FDD)
*   **Overall System**: A Django-based web interface controlling a distributed Python backend scanning engine.
*   **Sub-systems**:
    1.  **Scanner Engine**: The Python core that executes attacks.
    2.  **Parser Engine**: Reads OpenAPI/Swagger files to map endpoints.
    3.  **Reporting Engine**: Generates PDFs and real-time alerts.

## 5.5 Academic Question
> [!TIP]
> Since you don't have one defined yet, here are 3 suggestions:
> 1. "How can automated dynamic security testing (DAST) be optimized to minimize false positives in high-concurrency API environments?"
> 2. "To what extent can static analysis predictably identify business logic vulnerabilities (like BOLA) in modern RESTful architectures?"
> 3. "Can automated reconnaissance significantly reduce the attack surface of shadow APIs compared to manual auditing?"

## 8. Technology & Tools Justification
*   **Backend**: **Python (Django)** - Chosen for its robust ORM, security middleware, and rapid development capabilities.
*   **Scanning Logic**: **Requests (Python)** - Provides high-level HTTP capabilities with easy session management for authentication.
*   **Performance**: **ThreadPoolExecutor** - Used over standard loops to allow concurrent scanning of multiple endpoints without bottlenecking.
*   **Visualization**: **Vis.js** - Used for the "Topology Map" to give users a spatial understanding of their API structure.

## 9. Artefact Designs
*   **Milestone 1 (SAST)**: Implementation of `sast_engine.py` (Pattern-based detection).
*   **Milestone 2 (DAST)**: Implementation of `scan_engine.py` (Probing and payload injection).
*   **Milestone 3 (Integration)**: Building the dashboard, cron scheduler, and reporting logic.

## 11. Critical Evaluation
*   **Strengths**: High speed due to concurrency, low overhead (SQLite), and high accuracy in secret detection.
*   **Limitations**: Currently lacks support for GraphQL; AI remediation is still in the roadmap stage.

---

### Phase-based Milestones for Gantt (Section 7.3 & 12.2)
Your report requires both a "Major Milestone" Gantt and a "Detailed" one. Use the **[gantt_chart_proposal.md](file:///C:/Users/Lenovo/.gemini/antigravity/brain/ad1b343b-0786-430f-88a4-24280c26c1c3/gantt_chart_proposal.md)** I created earlier for the detailed one, and use the "Phases" listed there for the section 7.3 summary chart.
