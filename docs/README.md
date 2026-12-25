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

1. [Architecture & System Overview](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\01-architecture-and-overview.md)
   - Core concept, workflow, resume value proposition, and component architecture.
2. [Environment & Setup Guide](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\02-environment-and-system-setup.md)
   - VMware Workstation specs, Ubuntu 24.04 LTS configuration, PostgreSQL, Python virtual environment, Node.js, and FastAPI initial test.
3. [Database Design & Data Models](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\03-database-design-and-models.md)
   - Security-focused database schema (10 tables) and entity relationships.
4. [Authentication & Role-Based Access Control (RBAC)](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\04-auth-and-rbac.md)
   - JWT authentication, password hashing, roles (Analyst, Manager, Administrator), and route security.
5. [Security Event Model, Detection Engine & Risk Scoring](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\05-detection-engine-and-risk-scoring.md)
   - Normalized event schema, detection rules (Brute Force, SQLi, Privileged Abuse, Transaction Anomaly), and explainable 0–100 risk scoring.
6. [Incident Response & Audit Logging](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\06-incident-response-and-audit-logging.md)
   - Incident lifecycle state machine (NEW to CLOSED), audit log schema, and audit integrity principles.
7. [React SOC Analyst Dashboard](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\07-react-soc-dashboard.md)
   - Frontend architecture with Vite + React, dashboard layout, and 9 key analyst views.
8. [Controlled Security Testing & Evidence Collection](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\08-security-testing-and-scenarios.md)
   - 4 lab attack scenarios, evidence package generation, and optional tools (Nmap, OWASP ZAP).
9. [14-Day Build Plan & Testing Checklist](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\09-14-day-build-plan-and-checklist.md)
   - Day-by-day implementation roadmap and comprehensive 16-point QA checklist.
10. [Interview Preparation & Resume Guide](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\10-interview-prep-and-resume.md)
    - 17 critical interview questions, answer strategies, commit sequence, and resume description.
11. [Intrusion Detection & Prevention System (IDS/IPS)](file:///\\wsl.localhost\Ubuntu\home\alok\Project\docs\11-ids-ips-active-defense.md)
    - Perimeter firewall middleware, command injection/traversal heuristics, SOAR auto-quarantine, and React active defense console.

---

## 💡 Core Philosophy: *Build First, Add Tools Later*

> The strongest version of this project is not the one with the most security products installed. It is the one where you can confidently demonstrate the complete end-to-end chain:
> 
> **An event occurs → It is recorded → A detection rule evaluates it → Risk is calculated → An incident is created → An analyst investigates it → The action is audited → The dashboard displays verifiable evidence.**

