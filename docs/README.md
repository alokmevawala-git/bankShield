> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# BankShield Documentation

Welcome to the **BankShield** technical documentation. This documentation is derived from the *BankShield Professional Build Guide (VMware + Ubuntu 24.04 LTS — No Docker Edition)*.

---

## 📌 About BankShield

**BankShield** is a simulated banking cybersecurity platform that brings together application security monitoring, security-event ingestion, rule-based detection, explainable risk scoring, audit logging, incident lifecycle management, and a SOC-style analyst dashboard.

The system is deliberately designed to run on a single local Ubuntu virtual machine without heavy cloud infrastructure, container overhead, or expensive SIEM tooling.

```
Banking / Demo App  -->  Security Events + Audit Logs  -->  FastAPI Backend
                                                                  │
                                                          Detection Engine
                                                                  │
                                                             Risk Scoring
                                                                  │
                                                          Incident Management
                                                                  │
                                                          React SOC Dashboard
                                                                  │
                                                          GRC / Control Mapping
```

---

## 📚 Documentation Index

1. [Architecture & System Overview](./01-architecture-and-overview.md)
   - Core concept, workflow, resume value proposition, and component architecture.
2. [Environment & Setup Guide](./02-environment-and-system-setup.md)
   - VMware Workstation specs, Ubuntu 24.04 LTS configuration, PostgreSQL, Python virtual environment, Node.js, and FastAPI initial test.
3. [Database Design & Data Models](./03-database-design-and-models.md)
   - Security-focused database schema (10 tables) and entity relationships.
4. [Authentication & Role-Based Access Control (RBAC)](./04-auth-and-rbac.md)
   - JWT authentication, password hashing, roles (Analyst, Manager, Administrator), and route security.
5. [Security Event Model, Detection Engine & Risk Scoring](./05-detection-engine-and-risk-scoring.md)
   - Normalized event schema, detection rules (Brute Force, SQLi, Privileged Abuse, Transaction Anomaly), and explainable 0–100 risk scoring.
6. [Incident Response & Audit Logging](./06-incident-response-and-audit-logging.md)
   - Incident lifecycle state machine (NEW to CLOSED), audit log schema, and audit integrity principles.
7. [React SOC Analyst Dashboard](./07-react-soc-dashboard.md)
   - Frontend architecture with Vite + React, dashboard layout, and 9 key analyst views.
8. [Controlled Security Testing & Evidence Collection](./08-security-testing-and-scenarios.md)
   - 4 lab attack scenarios, evidence package generation, and optional tools (Nmap, OWASP ZAP).
9. [14-Day Build Plan & Testing Checklist](./09-14-day-build-plan-and-checklist.md)
   - Day-by-day implementation roadmap and comprehensive 16-point QA checklist.
10. [Interview Preparation & Resume Guide](./10-interview-prep-and-resume.md)
    - 17 critical interview questions, answer strategies, commit sequence, and resume description.
11. [Intrusion Detection & Prevention System (IDS/IPS)](./11-ids-ips-active-defense.md)
    - Perimeter firewall middleware, command injection/traversal heuristics, SOAR auto-quarantine, and React active defense console.

12. [Failure Policy](./12-failure-policy.md)
    - What fails open and what fails closed, and why.
13. [Compliance Mapping](./13-compliance-mapping.md)
    - NIST CSF 2.0, PCI DSS v4.0.1 and RBI 2026, with what is missing.
14. [Threat Model (STRIDE)](./14-threat-model.md)
    - Threats against the platform itself, defences, tests and open points.

---

## 💡 Core Philosophy: *Build First, Add Tools Later*

> The strongest version of this project is not the one with the most security products installed. It is the one where you can confidently demonstrate the complete end-to-end chain:
> 
> **An event occurs → It is recorded → A detection rule evaluates it → Risk is calculated → An incident is created → An analyst investigates it → The action is audited → The dashboard displays verifiable evidence.**

