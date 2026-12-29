# BankShield

> **A software-only security monitoring platform for a banking application: rules, grouping of alerts into incidents, accumulated risk, an analyst console and a tamper-evident audit log.**
> M.Tech thesis project. Runs on Windows 11 or Ubuntu 24.04, without Docker.

BankShield receives security events of a bank application, checks them with explainable rules, joins the alerts of one attack into one incident, and adds up small risks for each user, address and account until somebody has to look. The thesis measures whether these two ideas, **temporal correlation** and **risk-based alerting**, are better than simple methods.

**Where to start:** [short tour](docs/how-it-works.html) ([PDF](docs/how-it-works.pdf)) · [thesis](docs/thesis/thesis.pdf) · [10-minute demo script](docs/17-demo-script.md) · [traceability matrix](docs/15-traceability.md) · [decisions](docs/16-decisions.md)

## Results in short

The numbers, intervals and tests are in [Chapter 5 of the thesis](docs/thesis/05-evaluation.md). Every number there is compared with its result file by a test.

- **Fewer items to look at.** At normal load the grouping turns the alerts of a run into far fewer incidents.
- **Version 1 of the grouping was not better than simply grouping by source address.** Version 2, with knowledge about banking, was clearly better on six new attacks.
- **Accumulated risk finds slow attacks that single alerts miss.** A simple count of the same weak signals comes close.
- **Data by other people:** [false alarms on web traffic](improvement/WEB_FALSE_ALARMS.md), [grouping](improvement/AIT_ADS_FIT.md) and [order of alerts](improvement/AIT_ADS_RISK.md) of recorded attacks. The last one is not statistically significant.

## Limitations

- **The lab only generates events.** It is not an attack on a real bank application, and the same author wrote its attacks and the rules.
- The rules find clearly fewer of the public attack texts than of the author's own. They must not be used on request bodies (too many false alarms).
- After the evaluation the SQL rule was changed once more. The effect of that change on real traffic was not measured.
- An attacker who knows the limits and works slowly still escapes often.
- One server process, no encrypted connections, about 40 to 60 analysed events per second on one computer. Not ready for a real bank.
- Live attacks were run only against the deliberately vulnerable demo bank in an isolated VM, one run for each setting ([results](attacks/results/live_p7.md)).

The complete list is in [Chapter 6](docs/thesis/06-limitations.md).

---

## ⚡ Quick Start & Runbook

### Prerequisites
- **OS**: Windows 11 (PowerShell) for development, or Ubuntu 24.04 LTS (for example the attack VM)
- **Database**: PostgreSQL 16+ installed. On Windows and in the Ubuntu VM, setup creates a private database cluster for the project on `127.0.0.1:5440`, so you don't need the PostgreSQL superuser password or admin rights. CI uses a PostgreSQL service on port 5432.
- **Runtimes**: Python 3.12 and Node.js 22 LTS. Use `backend\.venv-win` on Windows (a Linux venv cannot be reused).

### 1. Windows (development host)
Install the tools once, then open a **new** PowerShell window so they are on `PATH`:
```powershell
winget install Python.Python.3.12
winget install PostgreSQL.PostgreSQL.16
winget install OpenJS.NodeJS.LTS
winget install Git.Git
```
Clone the repo and run setup from its root:
```powershell
git clone https://github.com/alokmevawala-git/bankShield.git
cd bankShield
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\setup.ps1
```
Setup creates `backend\.venv-win`, installs the pinned `backend\requirements.lock`, creates `backend\.env` with demo values and a random event token, starts the private database, creates the BankShield and demo bank databases, seeds both and the demo users, shares the event token, and installs the frontend packages. It is safe to run again.

After pulling a new version, run `seed.py` again from `backend/` (`.venv-win\Scripts\python seed.py`, on Linux `.venv/bin/python seed.py`). It upgrades the database and keeps your data. The backend refuses to start on an outdated database and says so.

Run the tests, then start and stop the platform:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tasks.ps1 test
backend\.venv-win\Scripts\python -m pytest lab\tests eval\tests demobank\tests attacks\tests -q
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\start.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\stop.ps1
```
- `start.ps1` also launches the **demo bank** on `http://127.0.0.1:8100` (VULNERABLE by default; set `$env:DEMOBANK_HARDENED='true'` first for the hardened "after" run). See [SECURITY.md](SECURITY.md) before running attacks against it.
- `reset.ps1` clears BankShield's events and IP blocks and reseeds both databases, for a clean run between attacks:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\reset.ps1
```
- `stop.ps1` stops the backend, demo bank and frontend, not the database. The database is not a Windows service, so start it again after a reboot:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows\pg-local.ps1 start
```
- Every sender of security events needs a service token. Setup creates it in `backend\.env`. If you set up before 2026-12-26, create it once and restart the backend:
```powershell
backend\.venv-win\Scripts\python scripts\ingest_token.py
```
- Setup also creates the key that signs the audit log. If you set up before 2026-12-27, create it, upgrade the database, then check the log:
```powershell
backend\.venv-win\Scripts\python scripts\audit_log.py key
```
- Setup also creates the key that signs logins. If you set up before 2026-12-28, run this before you upgrade the database:
```powershell
backend\.venv-win\Scripts\python scripts\mfa.py key
```
```powershell
cd backend; .\.venv-win\Scripts\python seed.py; cd ..
```
```powershell
backend\.venv-win\Scripts\python scripts\audit_log.py verify
```
- Only one clone can run its database at a time, because the port (5440) is fixed in `pg-local.ps1`. Use the same script with `stop` to stop it.
- The `-ExecutionPolicy Bypass` part applies to that one command only; it does not change your system setting.

More detail: `docs/02-environment-and-system-setup.md`.

#### Demo in one step (Windows)
After the setup, double-click `BankShield-Demo.cmd`. It starts everything, opens the console, and plays attack C1 each time you press Enter; Q stops it. The attack is played back as events, so nothing is really attacked, and stored data is kept. A short tour of the project: [`docs/how-it-works.html`](docs/how-it-works.html) ([PDF](docs/how-it-works.pdf)).

The start scripts use version 2 of the rules that group alerts into incidents. Tests and experiments use version 1, the version of the stored results. To choose yourself, set `CORRELATION_VERSION` in `backend/.env`.

### 2. Ubuntu Server VM (the live-attack path)
One clone, one script. These scripts build a private PostgreSQL cluster in `.pgdata` on `127.0.0.1:5440` (no `sudo`, no system service) and need no Docker. Run them from the repo root:
```bash
bash deploy/linux/setup.sh          # venv, deps, private DB cluster, both databases, token, seeds, frontend
bash deploy/linux/start.sh          # BankShield :8000, demo bank :8100, frontend :5173 (logs/PIDs in ./run/)
bash deploy/linux/reset.sh          # clear events + IP blocks and reseed both databases, between attack runs
bash deploy/linux/stop.sh           # stop the services (stop.sh --all also stops the database cluster)
```
- Bind to the VM's host-only address with `BIND_HOST`, and pick the demo bank mode with `DEMOBANK_HARDENED`:
```bash
BIND_HOST=192.168.56.10 DEMOBANK_HARDENED=false bash deploy/linux/start.sh
```

*(FastAPI boots on `http://<host>:8000` with Swagger UI at `/api/v1/docs`; the SOC console on `http://<host>:5173`; the demo bank on `http://<host>:8100`.)*

### 3. Safety: attacks and the demo bank
The demo bank (`demobank/`) is **intentionally vulnerable**. Run the live attack scripts only inside an isolated VM: host-only network, no bridged adapter, no shared folders, snapshot before each run, and attack nothing except the demo bank. Do not expose it to a network. Full rules are in **[SECURITY.md](SECURITY.md)**.

---

## 🌐 Live Service Endpoints & Demo Credentials

| Service | Address | Description |
| :--- | :--- | :--- |
| **React SOC Console** | [http://localhost:5173](http://localhost:5173) | Primary SOC Analyst & Operator Interface |
| **API Swagger UI** | [http://localhost:8000/api/v1/docs](http://localhost:8000/api/v1/docs) | Interactive OpenAPI REST Explorer |
| **Backend Health Check** | [http://localhost:8000/health](http://localhost:8000/health) | Live PostgreSQL & API Status Probe |

### Default Role-Based Access Accounts

| Role | Username | Password | Operational Capabilities |
| :--- | :--- | :--- | :--- |
| **SOC Analyst** | `analyst` | `AnalystPass123!` | Triage and judge incidents, quarantine & unblock threat IPs, view feeds |
| **SOC Manager** | `manager` | `ManagerPass123!` | As analyst, and also resolve and close incidents, read and check the audit log |
| **Administrator** | `admin` | `AdminPass123!` | Same rights as the manager in the console |
| **Customer** | `demo_user` | `UserPass123!` | Standard retail banking user (demonstrates RBAC restrictions) |

At the first login the console shows a QR code (and the key as text) for an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Aegis). Every later login asks for its six-digit code. Lost phone: `python scripts/mfa.py reset USERNAME`. Details: [docs/04](docs/04-auth-and-rbac.md).

> **Demo credentials only.** These accounts exist for the demo. They are created by `backend/seed.py` on a local, throwaway database. Never reuse them, never deploy them, and never expose the platform to a network with them in place. Change every password and the `SECRET_KEY` in `backend/.env` for anything beyond a local demo.

---

## 🏛️ High-Level System Architecture

```
+-----------------------------------------------------------------------------------------+
| Inbound Traffic (Attacker Probes, User Logins, API Calls, Financial Transfers)          |
+-----------------------------------------------------------------------------------------+
                                             │
                                             ▼
+-----------------------------------------------------------------------------------------+
| Block list check for every request (FastAPI middleware)                                  |
|   • Block list in memory: about 0.7 ms per request (lab/results/p8_load.md)             |
|   • Refuses blocked addresses with HTTP 403 (SECURITY_QUARANTINE)                       |
|   • Lets /health, /docs and /openapi.json through                                       |
+-----------------------------------------------------------------------------------------+
             │                                                         │
             │ (Quarantined IP)                                        │ (Clean Traffic)
             ▼                                                         ▼
+--------------------------+             +------------------------------------------------+
| HTTP 403 Forbidden Drop  |             | REST Ingestion Pipeline (/api/v1/events)       |
+--------------------------+             +------------------------------------------------+
                                                                       │
                                                                       ▼
+-----------------------------------------------------------------------------------------+
| Modular Detection & Intrusion Engine (app/detection/engine.py)                          |
|   • BRUTE_FORCE_SUSPECTED: Rapid failed auth bursts (k >= 5 in 2m window)               |
|   • SQL_INJECTION_INDICATOR: SQL meta-characters & union-select syntax probing          |
|   • PRIVILEGED_ACCESS_ABUSE: Unauthorized role deviations & policy bypasses             |
|   • TRANSACTION_ANOMALY_HIGH_VALUE, TRANSACTION_VELOCITY_BURST: large or rapid transfers|
|   • COMMAND_INJECTION_EXPLOIT: Shell metacharacters, RCE, reverse shell patterns        |
|   • PATH_TRAVERSAL_INDICATOR: Directory traversal, LFI, and sensitive file probing      |
|   • NETWORK_RECON_SCANNER: Vulnerability scanners (nmap, sqlmap) & fuzzing clusters     |
|   • Password spraying, impossible travel, structuring, mule accounts, insider reading   |
+-----------------------------------------------------------------------------------------+
                                             │
                                             ▼
+-----------------------------------------------------------------------------------------+
| Multi-Factor Risk Scoring Engine (app/services/risk_service.py)                         |
|   Risk Score = min(100, W_sev [0-40] + W_conf [0-25] + W_asset [0-20] + W_actor [0-15]) |
|   Classification: LOW (<30) | MEDIUM (30-59) | HIGH (60-84) | CRITICAL (85-100)         |
+-----------------------------------------------------------------------------------------+
                                             │
                       ┌─────────────────────┴─────────────────────┐
                       ▼                                           ▼
+----------------------------------------------+ +----------------------------------------+
| Incident Management Engine                   | | SOAR Auto-Quarantine (IPSService)      |
|   • Auto-tickets if score >= 60              | |   • Entity risk >= 140, 2+ alert events|
|   • 6-State Lifecycle: NEW -> TRIAGED ->     | |   • Automatically quarantines IP       |
|     INVESTIGATING -> CONTAINED -> RESOLVED   | |   • Updates in-memory firewall cache   |
|     -> CLOSED with RBAC gating & notes       | |   • Appends note to incident ticket    |
+----------------------------------------------+ +----------------------------------------+
                       │                                           │
                       └─────────────────────┬─────────────────────┘
                                             ▼
+-----------------------------------------------------------------------------------------+
| Audit Log & GRC Compliance Framework                                                    |
|   • Credential-free log of logins, incident and quarantine actions                      |
|   • Tamper-evident: hash chain, with signed digests outside the database                |
|   • Mapping to NIST CSF 2.0, PCI DSS v4.0.1 and RBI 2026, with what is missing (docs/13)|
+-----------------------------------------------------------------------------------------+
                                             │
                                             ▼
+-----------------------------------------------------------------------------------------+
| React SOC Analyst Console (http://localhost:5173)                                       |
|   • 8 pages: Overview, Incidents, Alerts, Events, Blocked addresses, Audit log,         |
|     Compliance, Lab results                                                             |
+-----------------------------------------------------------------------------------------+
```

---

## 🧪 Testing, Quality Assurance & Security Simulations

### 1. Automated Pytest Suite
Run the backend tests (Windows PowerShell shown; use `.venv/bin/pytest tests/ -v` on Ubuntu):
```powershell
cd backend
.\.venv-win\Scripts\python -m pytest tests -v
```
The backend tests need the running PostgreSQL server, but never touch your data: each run creates a schema of its own (`test_...`) on it, seeds it and drops it at the end, and uses its own signing key and signature file. Several runs can go on at the same time. A connection to the real tables is refused (`backend/tests/conftest.py`). The lab, evaluation, demo bank and attack tests run from the repo root (command in section 1 above). The current test counts are in [`improvement/PROGRESS.md`](improvement/PROGRESS.md). Coverage of the backend tests:
- Authentication & Anti-Enumeration (`test_auth.py`)
- Telemetry Ingestion & Filtering (`test_events.py`)
- Detection Heuristics (`test_detections.py`)
- Incident State Machine & RBAC (`test_incidents_and_risk.py`)
- Audit Trail Sanitization & GRC Mapping (`test_audit_and_grc.py`)
- Audit records for every action, refused request and reading of the log (`test_audit_coverage.py`)
- Tamper-evident audit log: edited, deleted, inserted, reordered, cut-off and rebuilt logs (`test_audit_chain.py`)
- The tests keep away from the real database (`test_isolation.py`)
- System Health (`test_health.py`)
- Active IPS Firewall, RCE & Quarantine (`test_ids_ips.py`), and which client address it trusts (`test_client_address.py`)
- Event sender authentication (`test_ingest_auth.py`)
- Input normalization and rule quality (`test_normalizer.py`, `test_rule_quality.py`)
- Behavior rules (`test_password_spraying.py`, `test_impossible_travel.py`, `test_structuring.py`, `test_insider_bulk_access.py`)
- Malformed and refused requests (`test_malformed_and_denied_events.py`)
- Correlation and entity risk (`test_correlation*.py`, `test_risk*.py`)

### 2. End-to-End Attack Simulation Harness
Start the backend first, then run the master simulation against it (these scripts only send HTTP to `127.0.0.1:8000`; attack strings are text in event fields and are never executed):
```powershell
backend\.venv-win\Scripts\python scripts\run_all_simulations.py
```
Executes all 5 controlled attack scenarios, and fails if one of them raises no alert:
- **Scenario A**: Credential stuffing & brute-force against `demo_user`.
- **Scenario B**: SQL injection payload injection (`UNION SELECT`).
- **Scenario C**: Analyst privileged access violation on sensitive audit routes.
- **Scenario D**: High-velocity abnormal wire transfer fraud pattern.
- **Scenario E**: Remote shell command execution (`cat /etc/passwd`) $\rightarrow$ detection $\rightarrow$ auto-quarantine $\rightarrow$ perimeter HTTP 403 interception $\rightarrow$ analyst unblock.

### 3. Tamper Demo for the Audit Log
Changes one audit row and shows that the check finds it, also after all hashes were calculated again. It uses a temporary database, never yours:
```powershell
backend\.venv-win\Scripts\python scripts\audit_tamper_demo.py
```
"Tamper-evident" means that a change is noticed, not that it is prevented. How it works and what it cannot do: [docs/06](docs/06-incident-response-and-audit-logging.md#tamper-evidence).

---

### 4. Repeat the Experiments
Runs the repeatable experiments again and compares every value with the stored results. New files go to `lab/out/reproduce`; no stored result is changed. The final runs on held-out data are left out on purpose, and the script lists them.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tasks.ps1 reproduce
```
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tasks.ps1 reproduce-full
```
The first takes about 2 minutes, the second about 35 minutes. On Linux: `make reproduce` and `make reproduce-full`.

### 5. Build the Thesis
Checks all numbers against the result files and writes `docs/thesis/thesis.html` and `thesis.pdf` (needs Microsoft Edge):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tasks.ps1 thesis
```

---

## 🧭 Where things live

| Environment | Role |
| :--- | :--- |
| **Windows 11 host** | Primary development: BankShield, the event-level lab, tests |
| **Isolated VM (Ubuntu 24.04 recommended)** | Clone the repo, run one setup script, attack the demo bank |

The project plan and live status are in [`improvement/`](improvement/): [PLAN](improvement/PLAN.md), [ROADMAP](improvement/ROADMAP.md), [PROGRESS](improvement/PROGRESS.md).

---

## 📚 Technical Documentation Index

Guides 01 to 11 began as the plan of the first build; where they differ from the thesis, the thesis is right.

- [**01 — Architecture & System Overview**](docs/01-architecture-and-overview.md)
- [**02 — Environment & System Setup Guide**](docs/02-environment-and-system-setup.md)
- [**03 — Database Design & Data Models**](docs/03-database-design-and-models.md)
- [**04 — Authentication & Role-Based Access Control (RBAC)**](docs/04-auth-and-rbac.md)
- [**05 — Detection Engine & Multi-Factor Risk Scoring**](docs/05-detection-engine-and-risk-scoring.md)
- [**06 — Incident Response & Audit Logging**](docs/06-incident-response-and-audit-logging.md)
- [**07 — React SOC Analyst Dashboard**](docs/07-react-soc-dashboard.md)
- [**08 — Controlled Security Testing & Evidence Collection**](docs/08-security-testing-and-scenarios.md)
- [**10 — Interview Preparation & Resume Guide**](docs/10-interview-prep-and-resume.md)
- [**11 — Intrusion Detection & Prevention System (IDS/IPS)**](docs/11-ids-ips-active-defense.md)
- [**12 — Failure Policy (fail open / fail closed)**](docs/12-failure-policy.md)
- [**13 — Compliance Mapping**](docs/13-compliance-mapping.md)
- [**14 — Threat Model (STRIDE)**](docs/14-threat-model.md)
- [**15 — Traceability Matrix**](docs/15-traceability.md)
- [**16 — Architecture Decision Records**](docs/16-decisions.md)
- [**17 — Demo Script (10 minutes)**](docs/17-demo-script.md)
- [**Thesis**](docs/thesis/thesis.pdf) (chapters in [`docs/thesis`](docs/thesis))

---

## 🚀 Implementation Plan
The steps of the project are in [`improvement/ROADMAP.md`](improvement/ROADMAP.md).

