# BankShield — Phase-by-Phase Implementation Plan (WSL Ubuntu Edition)

> **Cybersecurity Monitoring, Detection, Risk & Incident Response Platform**  
> Operating Environment: **WSL2 (Ubuntu Linux)** at `/home/alok/Project`  
> Host OS: Windows 11 / 10 | Frontend: React + Vite | Backend: FastAPI (Python 3.12+) | Database: PostgreSQL 16+

---

## 🎯 Executive Overview

BankShield is a full-stack cybersecurity operations and telemetry platform. It simulates real-world commercial banking activities while running an enterprise-grade Security Operations Center (SOC) defense suite:
- **Real-Time Telemetry & Event Ingestion**: Standardized JSON security telemetry capturing user, IP, resource, and contextual metadata.
- **Deterministic Detection Engine**: Rule-based detection covering brute-force credential stuffing, SQL injection markers, privilege abuse, and transactional anomalies.
- **Explainable Multi-Factor Risk Scoring**: A transparent mathematical formula (0–100) combining base severity, detection confidence, asset criticality, and actor privilege.
- **Incident Lifecycle State Machine**: Full operational ticket management (`NEW` ➔ `TRIAGED` ➔ `INVESTIGATING` ➔ `CONTAINED` ➔ `RESOLVED` ➔ `CLOSED`) with RBAC gating.
- **Immutable Audit Logging**: Zero-credential, non-repudiation logging for every security-sensitive action.
- **GRC & Compliance Mapping**: Direct linkage of threats and detections to NIST CSF and PCI-DSS control families.
- **Modern React SOC Dashboard**: High-clarity 9-view dark-mode analyst portal for telemetry monitoring, threat hunting, and incident triage.

---

## 🏗️ Architecture & WSL2 Deployment Topology

Because development takes place in **WSL Ubuntu** (`/home/alok/Project`), the architecture leverages native Linux execution for backend services and seamless Windows host access for the browser:

```
+-----------------------------------------------------------------------------------+
| Windows Host OS (Browser & Desktop Tools)                                         |
|                                                                                   |
|   • Web Browser: http://localhost:5173 (React SOC Dashboard)                      |
|   • API & Docs:  http://localhost:8000/docs (FastAPI Swagger UI)                  |
|   • Workspace:   \\wsl.localhost\Ubuntu\home\alok\Project                         |
+-----------------------------------------|-----------------------------------------+
                                          | Localhost Port Forwarding (WSL2)
+-----------------------------------------v-----------------------------------------+
| WSL2 Ubuntu Linux Guest Environment (/home/alok/Project)                          |
|                                                                                   |
|  [PostgreSQL 16+] <===============> [FastAPI Backend Service]                     |
|   Port: 5432                         Port: 8000 (uvicorn app.main:app)             |
|   User: bankshield_user              Python 3.12+ in .venv                         |
|   Database: bankshield                                                            |
|                                                ^                                  |
|                                                | JSON REST API / CORS             |
|                                                v                                  |
|                                     [React + Vite Frontend]                       |
|                                      Port: 5173 (Node.js LTS)                     |
|                                                                                   |
|  Subsystems & Background Services:                                                |
|   • Security Telemetry Ingestor:      /api/v1/events                              |
|   • Rule Detection Engine:            Brute-force, SQLi, Privilege, Anomalies     |
|   • Risk Scoring Calculator:          Weighted decomposition (0–100)              |
|   • Incident Management:              State transitions & analyst notes           |
|   • Audit Logger:                     Immutable non-repudiation trail             |
|   • Simulation & Scenario Harness:    Controlled attack test suites               |
+-----------------------------------------------------------------------------------+
```

---

## 🗺️ Roadmap & Phase Navigation

The project is structured into **10 progressive, tightly coupled implementation phases**. Each phase contains comprehensive technical specifications, file architectures, exact WSL commands, code templates, and verification milestones:

| Phase | Plan Document | Primary Focus | Key Deliverables |
| :---: | :--- | :--- | :--- |
| **01** | [`01-wsl-environment-and-toolchain.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\01-wsl-environment-and-toolchain.md) | **WSL Foundation & Environment** | WSL systemd, apt packages, PostgreSQL database setup, Python virtual environment, Node.js toolchain. |
| **02** | [`02-database-and-backend-foundation.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\02-database-and-backend-foundation.md) | **Database Schema & FastAPI Scaffold** | 10 core tables in SQLAlchemy, Alembic/schema init, seed data, FastAPI base router, `/health` endpoint. |
| **03** | [`03-authentication-and-rbac.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\03-authentication-and-rbac.md) | **JWT Authentication & RBAC** | bcrypt password hashing, JWT bearer tokens, role dependencies (`analyst`, `manager`, `administrator`), audit integration. |
| **04** | [`04-telemetry-and-event-ingestion.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\04-telemetry-and-event-ingestion.md) | **Telemetry Ingestion Pipeline** | Normalized JSON schema, `POST /api/v1/events` endpoint, event filtering & persistence, real-time logging. |
| **05** | [`05-detection-engine-and-rules.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\05-detection-engine-and-rules.md) | **Deterministic Detection Engine** | 4 core heuristics: Brute Force ($k \ge 5$ in 2m), SQL Injection markers, Privilege Abuse, Transaction Anomalies. |
| **06** | [`06-risk-scoring-and-incident-management.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\06-risk-scoring-and-incident-management.md) | **Explainable Risk & Incident State Machine** | Multi-factor risk formula (0–100), automated incident escalation ($\ge 60$), 6-state lifecycle, analyst notes. |
| **07** | [`07-audit-logging-and-grc-mapping.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\07-audit-logging-and-grc-mapping.md) | **Immutable Audit & GRC Compliance** | Audit logging interceptors, zero-credential enforcement, NIST CSF & PCI-DSS control matrix. |
| **08** | [`08-react-soc-dashboard.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\08-react-soc-dashboard.md) | **React SOC Analyst Dashboard** | Vite + React + Tailwind frontend, 9 SOC views, real-time event feeds, incident triage workflow, metrics. |
| **09** | [`09-security-simulation-and-evidence.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\09-security-simulation-and-evidence.md) | **Controlled Attack Testing & Evidence** | Scenarios A–D simulation scripts, attack validation, automated evidence generation (`evidence/` outputs). |
| **10** | [`10-qa-verification-and-deployment.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\10-qa-verification-and-deployment.md) | **Testing, Runbook & Portfolio Packaging** | Automated Pytest suite, full end-to-end QA checklist, startup scripts, resume & interview demonstration notes. |
| **11** | [`11-ids-ips-active-defense-engine.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\11-ids-ips-active-defense-engine.md) | **Intrusion Detection & Prevention (IDS/IPS)** | ASGI firewall middleware, Path Traversal & Command Injection heuristics, auto-quarantine (Score $\ge 85$), React blocklist controls. |

---

## 📁 Repository Directory Blueprint

By the end of Phase 10, the project directory in WSL (`/home/alok/Project`) will be organized as follows:

```
/home/alok/Project/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── auth.py             # Login, token refresh, current user
│   │   │   │   ├── events.py           # Telemetry ingestion & query
│   │   │   │   ├── detections.py       # Detection alert feed & review
│   │   │   │   ├── incidents.py        # Incident triage, notes, state transitions
│   │   │   │   ├── audit.py            # Immutable audit log read-only feed
│   │   │   │   ├── banking.py          # Simulated accounts, transfers, customers
│   │   │   │   ├── grc.py              # Controls & compliance mapping
│   │   │   │   └── ips.py              # Active IPS quarantine & unblock endpoints
│   │   │   └── router.py               # Combined API v1 router
│   │   ├── core/
│   │   │   ├── config.py               # Environment configuration (Pydantic BaseSettings)
│   │   │   ├── database.py             # SQLAlchemy engine & session factory
│   │   │   ├── middleware.py           # In-memory IPS firewall packet filter
│   │   │   └── security.py             # Password hashing, JWT creation & verification
│   │   ├── detection/
│   │   │   ├── engine.py               # Central rule dispatcher & evaluator
│   │   │   └── rules/
│   │   │       ├── brute_force.py      # Failed login window threshold rule
│   │   │       ├── sql_injection.py    # SQL meta-character payload parser
│   │   │       ├── privilege_abuse.py  # RBAC boundary deviation rule
│   │   │       ├── transaction_anomaly.py # Velocity & volume threshold rule
│   │   │       ├── rule_command_injection.py # RCE / shell injection heuristics
│   │   │       ├── rule_path_traversal.py    # Directory traversal / LFI parser
│   │   │       └── rule_network_recon.py     # Port scanner & fuzzing detector
│   │   ├── models/                     # SQLAlchemy declarative models (11 tables)
│   │   │   ├── user.py
│   │   │   ├── banking.py              # accounts, transactions
│   │   │   ├── telemetry.py            # security_events
│   │   │   ├── detection.py            # detections, risk_scores
│   │   │   ├── incident.py             # incidents, incident_notes
│   │   │   ├── audit.py                # audit_logs
│   │   │   ├── grc.py                  # controls, vulnerabilities
│   │   │   └── ips.py                  # blocked_ips active firewall table
│   │   ├── schemas/                    # Pydantic request/response schemas (auth, telemetry, ips)
│   │   ├── services/                   # Business logic layer
│   │   │   ├── risk_service.py         # Multi-factor score calculator
│   │   │   ├── incident_service.py     # State machine & transition rules
│   │   │   ├── ips_service.py          # SOAR auto-quarantine & cache sync
│   │   │   └── audit_service.py        # Safe audit emitter
│   │   └── main.py                     # FastAPI application factory & middleware
│   ├── tests/                          # Pytest test suite (25 automated tests)
│   │   ├── test_auth.py
│   │   ├── test_events.py
│   │   ├── test_detections.py
│   │   ├── test_incidents_and_risk.py
│   │   ├── test_audit_and_grc.py
│   │   ├── test_health.py
│   │   └── test_ids_ips.py             # Active IPS firewall & heuristics tests
│   ├── .env.example
│   ├── requirements.txt
│   └── seed.py                         # Initial database seeder (users, accounts, controls)
├── frontend/
│   ├── src/
│   │   ├── components/                 # Shared UI elements (badges, cards, tables, modals)
│   │   ├── views/                      # Dedicated SOC dashboard views
│   │   │   ├── OverviewView.jsx
│   │   │   ├── EventsView.jsx
│   │   │   ├── DetectionsView.jsx
│   │   │   ├── IncidentsView.jsx
│   │   │   ├── IpsView.jsx             # Active IPS Defense console view
│   │   │   ├── AuditView.jsx
│   │   │   └── GrcView.jsx
│   │   ├── services/                   # Axios API client
│   │   ├── context/                    # AuthContext & State management
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── package.json
│   ├── vite.config.js
│   └── tailwind.config.js
├── scripts/
│   ├── sim_brute_force.py              # Scenario A simulator
│   ├── sim_sqli.py                     # Scenario B simulator
│   ├── sim_privilege_abuse.py          # Scenario C simulator
│   ├── sim_transaction_anomaly.py      # Scenario D simulator
│   ├── sim_ids_ips.py                  # Scenario E simulator (RCE & IPS drop)
│   ├── run_all_simulations.py          # Master simulation harness
│   ├── start_backend.sh                # Single-command backend runner
│   └── start_frontend.sh               # Single-command frontend runner
├── evidence/                           # Captured simulation logs, screenshots & reports
├── docs/                               # Upstream design documents & architecture specs
├── plan/                               # Phase-by-phase implementation blueprints (this folder)
├── .gitignore
└── README.md
```

---

## ⚡ Execution Guidelines for WSL Ubuntu

1. **Terminal Context**: All bash commands in these phase documents are executed inside WSL Ubuntu:
   ```bash
   cd /home/alok/Project
   ```
2. **System Services**: In WSL2 with systemd enabled:
   ```bash
   sudo systemctl status postgresql
   ```
3. **Port Access**: WSL2 binds ports (`8000`, `5173`) to `localhost` on the Windows host automatically. You can navigate directly to `http://localhost:5173` in Chrome/Edge on Windows.
4. **Virtual Environment Hygiene**: Always activate the Python virtual environment (`source backend/.venv/bin/activate`) before running python scripts or backend services.
5. **No Docker Mandate**: All services run natively on Ubuntu packages (`postgresql`, `python3`, `node`) for maximum performance, minimal resource usage, and transparent debugging.

