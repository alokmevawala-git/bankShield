# 07 - React SOC Analyst Dashboard

## Overview

The BankShield frontend is built using **React** and **Vite**. It provides a Security Operations Center (SOC) analyst interface designed for high information clarity, minimal visual noise, and rapid triage capability.

---

## Setup & Initialization

Inside the Ubuntu VM:

```bash
cd ~/BankShield
npm create vite@latest frontend -- --template react
cd frontend
npm install
npm install lucide-react axios clsx tailwindcss   # Recommended UI utilities
npm run dev
```

The frontend development server runs at `http://localhost:5173`. The browser sends API requests directly to FastAPI on port 8000 of the same host.

---

## The 9 Essential Dashboard Sections

The user interface is divided into 9 dedicated views to support the complete analyst triage workflow:

```
+-------------------------------------------------------------------------------+
| BankShield SOC                                           [Role: Analyst] [User] |
+-------------------------------------------------------------------------------+
| [1. Overview]   | Active Incidents: 4 | High Alerts: 12 | Events (1h): 1,420    |
+-----------------+-------------------------------------------------------------+
| [2. Events]     | Filterable log stream of incoming normalized JSON events   |
+-----------------+-------------------------------------------------------------+
| [3. Detections] | Rules triggered (Brute Force, SQLi, Anomaly, etc.)          |
+-----------------+-------------------------------------------------------------+
| [4. Risk Dist]  | Visual breakdown: Critical (2), High (5), Med (11), Low (24)|
+-----------------+-------------------------------------------------------------+
| [5. Incidents]  | Incident queue table: Status, Assignee, Severity, Age       |
+-----------------+-------------------------------------------------------------+
| [6. Details]    | Incident inspector: Timeline, Associated Events, Notes      |
+-----------------+-------------------------------------------------------------+
| [7. Audit Trail]| Log of admin and login actions, and a check for tampering   |
+-----------------+-------------------------------------------------------------+
| [8. Vulns]      | Tracked vulnerabilities discovered in testing / scans       |
+-----------------+-------------------------------------------------------------+
| [9. GRC / Map]  | Direct mapping of detections to NIST CSF & PCI-DSS controls |
+-------------------------------------------------------------------------------+
```

### Detailed Breakdown of Sections

1. **Security Overview**
   * Top-line metrics: Open incidents by severity, hourly event volume, active threat indicators, and system health status.
2. **Recent Security Events**
   * Real-time tabular feed showing incoming events (`timestamp`, `source_ip`, `username`, `event_type`, `severity`).
   * Supports filtering by IP, event type, and date range.
3. **Detections View**
   * Displays fired detection rules with confidence scores and triggering event references.
4. **Risk / Severity Distribution**
   * Graphical cards or bar/pie charts displaying the breakdown across `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` classifications.
5. **Open Incidents Queue**
   * Sortable table of active tickets with actionable status badges (`NEW`, `TRIAGED`, `INVESTIGATING`, `CONTAINED`).
6. **Incident Details & Investigation Pane**
   * Drill-down view for an individual incident:
     * Full risk score breakdown (severity + confidence + asset + privilege + repetition).
     * Attached security events and forensic timeline.
     * Status transition dropdown (with permission checking).
     * Chronological analyst investigation notes.
7. **Audit Trail**
   * Searchable log of administrative actions, user logins, and incident status updates.
8. **Vulnerabilities Tracker**
   * Catalog of known application weaknesses, remediation steps, and patch verification statuses.
9. **GRC / Control Mapping**
   * Matrix of the controls BankShield helps with (NIST CSF 2.0, PCI DSS v4.0.1, RBI 2026): supported, partly or not met, and what is missing.

---

## What the console shows since P7 (2026-12-27)

| Page | New | Source |
|---|---|---|
| Overview | Live charts, updated every 5 seconds, for the last hour, 24 hours or 7 days: events, alerts, highest risk against the ticket limit, verdicts, precision. Also as a table | `GET /metrics/live` |
| Detections | ATT&CK tactic and technique | `GET /detections` |
| Incidents | Attack graph: one box per rule, one column per tactic in the order they were seen, lines with the reason why the alerts belong together. Timeline with alerts and notes. Verdict: real attack or false alarm | `GET /incidents/{id}/chain`, `POST /incidents/{id}/verdict` |
| Lab Results | The saved reports of the event-level lab. They do not change while the system runs | `GET /lab-results` |

* **Precision** is the share of real attacks among all verdicts given so far. Incidents without a verdict do not count, so it depends on what the analysts chose to judge. It is not the precision measured in the lab.
* A verdict can be changed or taken back. The incident keeps the last one; the audit log keeps all of them. Judging a new incident also takes it to "triaged", so correlation no longer merges it into another one.
* Alerts are counted at the time of their event, because that is the time the attack happened.
* The page for lab results can read only the files listed in `backend/app/api/v1/lab_results.py`. Reports are shown as text and tables, never as HTML.
* **See an attack in the console:** `lab/README.md`, "Show an attack in the console".

The plan above is the original one of the first build. The console has no page for vulnerabilities.

---

## Design Best Practices

* **Clarity over complexity**: Favor clean data tables, unmistakable severity badges (Red = Critical, Orange = High, Yellow = Medium, Blue = Low), and readable timestamps over complex 3D animations or clutter.
* **Responsive status updates**: Status transitions trigger immediate optimistic UI updates or quick state refreshes backed by FastAPI audit logs.
* **Role-Aware UI**: Disable or hide admin/manager features (such as closing incidents or editing user roles) when logged in under the `analyst` role.

