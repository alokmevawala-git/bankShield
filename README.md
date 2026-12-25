# BankShield

> **Cybersecurity Monitoring, Detection, Explainable Risk, SOAR Incident Response & Active IPS Defense Platform**  
> Native Linux Execution (WSL2 Ubuntu 24.04 / VMware LTS) — *Strict No-Docker Architecture*

BankShield is an enterprise-grade cybersecurity operations platform designed for financial technology environments. It provides complete end-to-end visibility across application telemetry, heuristic intrusion detection, multi-factor risk scoring, automated SOAR incident escalation, immutable GRC audit logging, perimeter active defense (IPS firewall), and an interactive React SOC analyst console.

---

## ⚡ Quick Start & Runbook

### Prerequisites
- **OS**: Ubuntu 24.04 LTS (WSL2 or VMware VM)
- **Database**: PostgreSQL 16+ running locally on port 5432
- **Runtimes**: Python 3.12+ (in `backend/.venv`) and Node.js 20+ LTS

### 1. Start the Platform
Open two WSL terminal windows (or run in background):

**Terminal 1 — Backend & Database:**
```bash
cd /home/alok/Project
./scripts/start_backend.sh
```
*(FastAPI server boots on `http://localhost:8000` with Swagger UI at `http://localhost:8000/api/v1/docs`)*

**Terminal 2 — React SOC Console:**
```bash
cd /home/alok/Project
./scripts/start_frontend.sh
```
*(React + Vite SOC Console boots on `http://localhost:5173`)*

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
| **SOC Analyst** | `analyst` | `AnalystPass123!` | Ingest telemetry, triage incidents, quarantine & unblock threat IPs, view feeds |
| **SOC Manager** | `manager` | `ManagerPass123!` | Approve ticket containment & resolution (`RESOLVED` $\rightarrow$ `CLOSED`), manage GRC controls |
| **Administrator** | `admin` | `AdminPass123!` | Full unrestricted administrative access and system configuration |
| **Customer** | `demo_user` | `UserPass123!` | Standard retail banking user (demonstrates RBAC restrictions) |

---

## 🏛️ High-Level System Architecture

```
+-----------------------------------------------------------------------------------------+
| Inbound Traffic (Attacker Probes, User Logins, API Calls, Financial Transfers)          |
+-----------------------------------------------------------------------------------------+
                                             │
                                             ▼
+-----------------------------------------------------------------------------------------+
| [Phase 11] Perimeter IPS Firewall Middleware (FastAPI / Starlette)                       |
|   • Sub-millisecond in-memory cache lookup (< 0.1 ms latency)                           |
|   • Drops blacklisted IPs immediately with HTTP 403 Forbidden (SECURITY_QUARANTINE)     |
|   • Whitelists operational probes (/health, /docs, /openapi.json)                       |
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
|   • TRANSACTION_ANOMALY: High-velocity & abnormal value wire transfers                 |
|   • COMMAND_INJECTION_EXPLOIT: Shell metacharacters, RCE, reverse shell patterns        |
|   • PATH_TRAVERSAL_INDICATOR: Directory traversal, LFI, and sensitive file probing      |
|   • NETWORK_RECON_SCANNER: Vulnerability scanners (nmap, sqlmap) & fuzzing clusters     |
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
|   • Auto-tickets if score >= 60              | |   • Triggers when Risk Score >= 85     |
|   • 6-State Lifecycle: NEW -> TRIAGED ->     | |   • Automatically quarantines IP       |
|     INVESTIGATING -> CONTAINED -> RESOLVED   | |   • Updates in-memory firewall cache   |
|     -> CLOSED with RBAC gating & notes       | |   • Appends note to incident ticket    |
+----------------------------------------------+ +----------------------------------------+
                       │                                           │
                       └─────────────────────┬─────────────────────┘
                                             ▼
+-----------------------------------------------------------------------------------------+
| Immutable Audit Log & GRC Compliance Framework                                           |
|   • Zero-credential non-repudiation logging for all state changes & security events     |
|   • Formal mapping against NIST CSF (PR.AC, DE.AE, RS.AN) and PCI-DSS (10.2, 11.4)      |
+-----------------------------------------------------------------------------------------+
                                             │
                                             ▼
+-----------------------------------------------------------------------------------------+
| React SOC Analyst Console (http://localhost:5173)                                       |
|   • 7 Operations Views: Overview, Events, Detections, Incidents, IPS Defense, Audit, GRC |
+-----------------------------------------------------------------------------------------+
```

---

## 🧪 Testing, Quality Assurance & Security Simulations

### 1. Automated Pytest Suite (25 Tests)
Run the full test suite in WSL:
```bash
cd /home/alok/Project/backend
.venv/bin/pytest tests/ -v
```
All 25 tests pass with 0 warnings:
- Authentication & Anti-Enumeration (`test_auth.py`)
- Telemetry Ingestion & Filtering (`test_events.py`)
- Detection Heuristics (`test_detections.py`)
- Incident State Machine & RBAC (`test_incidents_and_risk.py`)
- Audit Trail Sanitization & GRC Mapping (`test_audit_and_grc.py`)
- System Health (`test_health.py`)
- Active IPS Firewall, RCE & Quarantine (`test_ids_ips.py`)

### 2. End-to-End Attack Simulation Harness
Run the master attack simulation against the live platform:
```bash
cd /home/alok/Project
backend/.venv/bin/python scripts/run_all_simulations.py
```
Executes all 5 controlled attack scenarios:
- **Scenario A**: Credential stuffing & brute-force against `demo_user`.
- **Scenario B**: SQL injection payload injection (`UNION SELECT`).
- **Scenario C**: Analyst privileged access violation on sensitive audit routes.
- **Scenario D**: High-velocity abnormal wire transfer fraud pattern.
- **Scenario E**: Remote shell command execution (`cat /etc/passwd`) $\rightarrow$ detection $\rightarrow$ auto-quarantine $\rightarrow$ perimeter HTTP 403 interception $\rightarrow$ analyst unblock.

---

## 💻 Accessing on Windows Host

The project is mirrored and synchronized across both environments on your device:

| Environment | Path | Access Purpose |
| :--- | :--- | :--- |
| **WSL2 Ubuntu (Live Runtime)** | `/home/alok/Project` or `\\wsl.localhost\Ubuntu\home\alok\Project` | Native service execution, PostgreSQL, tests |
| **Windows Host (Local Clone)** | `C:\Users\Alok Mevawala\Documents\BankShield` | Native Windows filesystem mirror, offline reference |

---

## 📚 Technical Documentation Index

Detailed engineering guides extracted from the build specification:

- [**01 — Architecture & System Overview**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\01-architecture-and-overview.md)
- [**02 — Environment & System Setup Guide**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\02-environment-and-system-setup.md)
- [**03 — Database Design & Data Models**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\03-database-design-and-models.md)
- [**04 — Authentication & Role-Based Access Control (RBAC)**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\04-auth-and-rbac.md)
- [**05 — Detection Engine & Multi-Factor Risk Scoring**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\05-detection-engine-and-risk-scoring.md)
- [**06 — Incident Response & Audit Logging**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\06-incident-response-and-audit-logging.md)
- [**07 — React SOC Analyst Dashboard**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\07-react-soc-dashboard.md)
- [**08 — Controlled Security Testing & Evidence Collection**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\08-security-testing-and-scenarios.md)
- [**09 — 14-Day Build Plan & Testing Checklist**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\09-14-day-build-plan-and-checklist.md)
- [**10 — Interview Preparation & Resume Guide**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\10-interview-prep-and-resume.md)
- [**11 — Intrusion Detection & Prevention System (IDS/IPS)**](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\11-ids-ips-active-defense.md)

---

## 🚀 Phase-by-Phase Master Implementation Plan
The master roadmap tracking all implementation stages is available in [`plan/README.md`](file:///\\wsl.localhost\Ubuntu\home\alok\Project\plan\README.md).

