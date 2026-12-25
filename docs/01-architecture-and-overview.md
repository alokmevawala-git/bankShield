# 01 - Architecture & System Overview

## Overview

**BankShield** is an end-to-end cybersecurity monitoring, detection, risk scoring, and incident response platform. It simulates a modern banking application environment while integrating SOC (Security Operations Center) defense mechanisms and GRC (Governance, Risk, and Compliance) control mapping.

Designed for local execution on a standard laptop (developed natively on Windows 11; Ubuntu is used for the attack VM), it eliminates the need for Docker, heavy SIEM stacks (like Splunk or Elastic), paid cloud services, or multi-VM topologies during initial implementation.

---

## Core Data & Security Flow

The system operates across a clear, interconnected event pipeline:

```mermaid
flowchart TD
    A[Banking / Demo Application] -->|Produces Events & Actions| B[Security Events + Audit Logs]
    B -->|Ingested via API| C[FastAPI Backend]
    C -->|Evaluates Rules| D[Detection Engine]
    D -->|Calculates Weighted Score| E[Risk Scoring Engine]
    E -->|Generates Alert / Ticket| F[Incident Management]
    F -->|Visualizes & Triage| G[React SOC Dashboard]
    G -->|Traceability & Compliance| H[GRC / Control Mapping]
```

1. **Banking / Demo Application**: Generates authentic application activity (logins, account lookups, transfers, administrative adjustments).
2. **Security Events & Audit Logs**: Activity is normalized into structured JSON payloads capturing actor, IP, timestamp, action, and context.
3. **FastAPI Backend**: Serves as the central control plane, persisting data to PostgreSQL and routing events.
4. **Detection Engine**: Evaluates incoming events against deterministic, rule-based heuristics (brute force, injection markers, privilege misuse, transaction anomalies).
5. **Risk Scoring Engine**: Applies a transparent, multi-factor scoring formula (0–100) combining severity, confidence, criticality, and user privilege.
6. **Incident Management**: Automatically creates actionable incidents for threshold-exceeding detections and tracks analysts' workflows.
7. **React SOC Dashboard**: Provides an intuitive, responsive interface for SOC analysts to inspect events, review alerts, update ticket statuses, and audit actions.
8. **GRC / Control Mapping**: Associates detected behaviors and incidents with security frameworks (e.g., NIST, CIS, PCI-DSS controls).

---

## System Architecture

The host and guest system architecture is intentionally lightweight:

```
+---------------------------------------------------------------+
| Windows Host Machine (Laptop / PC)                            |
|                                                               |
|  +---------------------------------------------------------+  |
|  | VMware Workstation (Ubuntu 24.04 LTS Guest VM)          |  |
|  |                                                         |  |
|  |  [PostgreSQL 16+] <---> [FastAPI App (Python 3.12)]     |  |
|  |                                ^                        |  |
|  |                                | HTTP / JSON REST API   |  |
|  |                                v                        |  |
|  |                   [React + Vite Frontend (Node.js)]     |  |
|  |                                                         |  |
|  |  Included Services:                                     |  |
|  |   • Rule-Based Detection Engine                         |  |
|  |   • Explainable Risk Scoring Engine                     |  |
|  |   • Audit Logging & RBAC Enforcement                    |  |
|  |   • Local Git Version Control                           |  |
|  +---------------------------------------------------------+  |
+---------------------------------------------------------------+
```

---

## What Makes This Resume-Worthy

Many cybersecurity portfolio projects simply deploy off-the-shelf tools (e.g., deploying Wazuh or setting up a pre-configured Splunk trial) without demonstrating how detections and security workflows actually operate under the hood.

**BankShield distinguishes itself because it demonstrates full-spectrum understanding:**
* **End-to-End Traceability**: You can demonstrate every step of the security lifecycle: from raw telemetry generation to detection, risk evaluation, incident tracking, and audit logging.
* **Explainability**: Instead of relying on a black-box ML model or proprietary rule engine, the risk scoring and detection rules are mathematically explainable and verifiable.
* **Engineering Rigor**: Combines cybersecurity principles with software engineering best practices: REST API design, transactional data integrity, role-based access control, and clean UI design.
* **No Bloat**: Demonstrates that you can build functional, high-value tooling within constrained resource budgets.

