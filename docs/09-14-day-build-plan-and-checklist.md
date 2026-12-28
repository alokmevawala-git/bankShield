# 09 - 14-Day Build Plan & Testing Checklist

> **Historical document.** The plan of the first build. The current plan is `improvement/PLAN.md`.

## 14-Day Implementation Roadmap

Follow this incremental, day-by-day plan to build BankShield methodically without getting overwhelmed by infrastructure:

| Day | Primary Milestone | Key Deliverables |
| :---: | :--- | :--- |
| **Day 1** | **VMware & Ubuntu Setup** | Install VMware Workstation, create Ubuntu 24.04 VM, update apt packages, take baseline VM snapshot. |
| **Day 2** | **Python & Database Setup** | Install Python 3.12, configure `.venv`, install and secure PostgreSQL, create `bankshield_user` and database. |
| **Day 3** | **FastAPI Foundation & Models** | Initialize FastAPI project, write SQLAlchemy models for the 10 core tables, test `/health` endpoint. |
| **Day 4** | **Authentication & RBAC** | Implement JWT login, password hashing with bcrypt, role definitions (`analyst`, `manager`, `admin`), route protection dependencies. |
| **Day 5** | **Security Event Ingestion** | Build event ingestion endpoint (`/api/v1/events`), validate normalized JSON schema, write raw events to database. |
| **Day 6** | **Detection Engine** | Implement detection rules (Brute Force, SQLi indicator, Privileged abuse, Transaction anomaly); trigger detection creation. |
| **Day 7** | **Risk Scoring Engine** | Implement multi-factor scoring formula (0–100), severity mapping, store decomposed weights in database. |
| **Day 8** | **Incident Management** | Build incident lifecycle state machine (`NEW` -> `TRIAGED` -> `INVESTIGATING` -> `CONTAINED` -> `RESOLVED` -> `CLOSED`). |
| **Day 9** | **Audit Logging** | Hook audit logs into auth, incident transitions, and sensitive actions; make changes to the log detectable, and never log credentials. |
| **Day 10** | **React Frontend Scaffold** | Initialize React + Vite project, configure layout, header, navigation, and state management. |
| **Day 11** | **Connect Dashboard to API** | Build out the 9 dashboard sections, connect to FastAPI REST endpoints, test live data rendering and incident triage actions. |
| **Day 12** | **Controlled Security Scenarios** | Run Scenarios A–D (Brute Force, SQLi, Privilege Abuse, Anomaly), verify system reactions, capture evidence packages. |
| **Day 13** | **Documentation & Media** | Capture high-resolution UI screenshots, compile `explanation.md` files for scenarios, organize the `/docs` folder. |
| **Day 14** | **Git Cleanup & Interview Prep** | Verify `.gitignore`, clean sensitive secrets, rehearse the 17 technical interview questions, polish portfolio repository. |

---

## Comprehensive QA & Testing Checklist

Verify every single item before presenting or pushing to GitHub:

- [ ] **Backend Service**: Backend starts cleanly via `uvicorn app.main:app` without unhandled warnings or exceptions.
- [ ] **Health Check**: `GET /health` returns HTTP 200 and healthy JSON response.
- [ ] **Database Connection**: PostgreSQL handles active connections and transactions reliably.
- [ ] **User Registration & Login**: Valid credentials return JWT; invalid credentials return HTTP 401 without user enumeration.
- [ ] **RBAC Enforcement**: Unauthorized roles receive HTTP 403 Forbidden when accessing restricted endpoints.
- [ ] **Security Event Ingestion**: Ingested events validate against the normalized JSON schema and persist to PostgreSQL.
- [ ] **Audit Trail Generation**: Security-sensitive actions generate comprehensive, un-redacted audit entries.
- [ ] **Brute-Force Rule**: $\ge 5$ failed logins within 2 minutes generates `BRUTE_FORCE_SUSPECTED` detection.
- [ ] **Suspicious-Input Rule**: Injected SQL metacharacters trigger `SQL_INJECTION_INDICATOR` detection.
- [ ] **Privileged-Action Rule**: Unauthorized administrative actions trigger `PRIVILEGED_ACCESS_ABUSE`.
- [ ] **Risk Score Calculation**: Transparent weights are computed and summed to a normalized 0–100 score.
- [ ] **Incident Generation**: Detections with scores $\ge 60$ automatically spawn an incident in `NEW` status.
- [ ] **Incident State Transitions**: Analyst can transition incidents through the lifecycle; managers can approve closure.
- [ ] **React Dashboard Integration**: Dashboard accurately displays live metrics, events, detections, and incident queues.
- [ ] **Error Handling**: API handles malformed payloads gracefully without exposing stack traces.
- [ ] **Secret Hygiene**: `.env`, `.venv`, and database passwords are strictly excluded via `.gitignore`.
- [ ] **Automated Tests**: Unit and integration test suite (`pytest`) runs and passes completely.

