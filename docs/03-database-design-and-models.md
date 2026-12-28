# 03 - Database Design & Data Models

> **Original design.** The tables below were planned for the first build, and some columns were built differently. What exists is in `backend/app/models/` and `backend/migrations/`. Built later: `incident_notes`, `blocked_ips`, `refresh_tokens`, `incident_members`, `detection_entities`, `detection_links`, `entity_risk` and `risk_contributions`.

## Design Philosophy

In BankShield, the database is intentionally optimized around **security telemetry, observability, and auditability** rather than attempting to reproduce an exhaustive enterprise banking core. The banking tables exist to generate realistic state, while the security tables capture, assess, and document operational threats and responses.

---

## Entity Relationship Overview

```mermaid
erDiagram
    USERS ||--o{ ACCOUNTS : owns
    ACCOUNTS ||--o{ TRANSACTIONS : executes
    USERS ||--o{ AUDIT_LOGS : performs
    SECURITY_EVENTS ||--o{ DETECTIONS : triggers
    DETECTIONS ||--o{ INCIDENTS : escalates_to
    INCIDENTS ||--|| RISK_SCORES : evaluated_by
    CONTROLS ||--o{ DETECTIONS : maps_to
    VULNERABILITIES ||--o{ INCIDENTS : associated_with
```

---

## The 10 Core Tables

### 1. `users`
Stores system actors (analysts, managers, admins) and simulated banking customers.
* `id` (UUID / Integer, Primary Key)
* `username` (VARCHAR, Unique, Indexed)
* `email` (VARCHAR, Unique)
* `hashed_password` (VARCHAR)
* `role` (VARCHAR: `analyst`, `manager`, `administrator`, `customer`)
* `is_active` (BOOLEAN, Default: `true`)
* `created_at` (TIMESTAMP WITH TIME ZONE)

### 2. `accounts`
Simulated customer bank accounts used to generate baseline and anomalous banking operations.
* `id` (UUID / Integer, Primary Key)
* `user_id` (Foreign Key -> `users.id`)
* `account_number` (VARCHAR, Unique)
* `balance` (DECIMAL(15, 2))
* `account_type` (VARCHAR: `checking`, `savings`)
* `status` (VARCHAR: `active`, `frozen`, `closed`)
* `created_at` (TIMESTAMP WITH TIME ZONE)

### 3. `transactions`
Records monetary movements, enabling detection of fraud or anomalous financial transfers.
* `id` (UUID / Integer, Primary Key)
* `source_account_id` (Foreign Key -> `accounts.id`)
* `destination_account_id` (VARCHAR / Foreign Key)
* `amount` (DECIMAL(15, 2))
* `transaction_type` (VARCHAR: `transfer`, `withdrawal`, `deposit`)
* `status` (VARCHAR: `pending`, `completed`, `flagged`, `rejected`)
* `timestamp` (TIMESTAMP WITH TIME ZONE)

### 4. `security_events`
Stores normalized raw security events generated across the application, API, and network endpoints.
* `id` (UUID / Integer, Primary Key)
* `timestamp` (TIMESTAMP WITH TIME ZONE, Indexed)
* `source` (VARCHAR: e.g., `web`, `api`, `auth_service`)
* `event_type` (VARCHAR: e.g., `login_failed`, `login_success`, `query_executed`, `fund_transfer`)
* `username` (VARCHAR, Indexed)
* `source_ip` (VARCHAR / INET, Indexed)
* `resource` (VARCHAR: e.g., `/api/v1/auth/login`, `/api/v1/admin/users`)
* `severity` (VARCHAR: `info`, `low`, `medium`, `high`, `critical`)
* `metadata` (JSONB: dynamic extra context such as user-agent, payload snippets, failure reasons)
* `analysis` (VARCHAR: `pending`, `done`, or `failed` if a rule crashed on the event; see `docs/12`)

### 5. `detections`
Created when an ingested event (or cluster of events) trips a rule in the Detection Engine.
* `id` (UUID / Integer, Primary Key)
* `event_id` (Foreign Key -> `security_events.id`, Nullable for aggregated events)
* `rule_name` (VARCHAR: e.g., `BRUTE_FORCE_SUSPECTED`, `SQL_INJECTION_INDICATOR`)
* `description` (TEXT: Detailed narrative explaining why the detection fired)
* `severity` (VARCHAR: `low`, `medium`, `high`, `critical`)
* `confidence_score` (FLOAT: 0.0 to 1.0)
* `is_resolved` (BOOLEAN, Default: `false`)
* `created_at` (TIMESTAMP WITH TIME ZONE)

### 6. `risk_scores`
Provides explainable, decomposed risk metrics associated with incidents or detections.
* `id` (UUID / Integer, Primary Key)
* `detection_id` (Foreign Key -> `detections.id`, Nullable)
* `base_severity_weight` (FLOAT, 0 to 40)
* `confidence_factor` (FLOAT, 0 to 25)
* `asset_criticality` (FLOAT, 0 to 20)
* `actor_privilege` (FLOAT, 0 to 15)
* `composite_score` (FLOAT, 0 to 100)
* `severity_label` (VARCHAR: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
* `calculated_at` (TIMESTAMP WITH TIME ZONE)

### 7. `incidents`
Actionable security tickets tracked through their investigation and mitigation lifecycle.
* `id` (UUID / Integer, Primary Key)
* `detection_id` (Foreign Key -> `detections.id`)
* `title` (VARCHAR)
* `description` (TEXT)
* `severity` (VARCHAR: `low`, `medium`, `high`, `critical`)
* `status` (VARCHAR: `NEW`, `TRIAGED`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `CLOSED`)
* `assigned_analyst_id` (Foreign Key -> `users.id`, Nullable)
* `analyst_notes` (TEXT)
* `affected_user` (VARCHAR)
* `affected_resource` (VARCHAR)
* `created_at` (TIMESTAMP WITH TIME ZONE)
* `updated_at` (TIMESTAMP WITH TIME ZONE)
* `closed_at` (TIMESTAMP WITH TIME ZONE, Nullable)

### 8. `audit_logs`
Tamper-evident record of logins, incident changes and quarantine actions. Changes are not prevented, but the check finds them (see [docs/06](06-incident-response-and-audit-logging.md#tamper-evidence)). The fields below are the original design; the real columns are in `backend/app/models/audit.py`, including `prev_hash` and `hash`.
* `id` (UUID / Integer, Primary Key)
* `timestamp` (TIMESTAMP WITH TIME ZONE, Indexed)
* `actor_user_id` (Foreign Key -> `users.id`, Nullable for anonymous/failed actions)
* `action` (VARCHAR: e.g., `LOGIN_ATTEMPT`, `ROLE_UPDATED`, `INCIDENT_STATUS_CHANGED`, `PASSWORD_RESET`)
* `resource_type` (VARCHAR: e.g., `user`, `incident`, `database_config`)
* `resource_id` (VARCHAR)
* `source_ip` (VARCHAR / INET)
* `result` (VARCHAR: `SUCCESS`, `FAILURE`, `DENIED`)
* `details` (JSONB: context without passwords, tokens, or private secrets)

### 9. `vulnerabilities`
Findings identified through automated security scanners (e.g., OWASP ZAP, Nmap) or manual code reviews.
* `id` (UUID / Integer, Primary Key)
* `title` (VARCHAR)
* `description` (TEXT)
* `cve_id` (VARCHAR, Nullable)
* `severity` (VARCHAR: `low`, `medium`, `high`, `critical`)
* `component` (VARCHAR: e.g., `auth_api`, `react_client`)
* `remediation` (TEXT)
* `status` (VARCHAR: `open`, `in_progress`, `mitigated`)
* `discovered_at` (TIMESTAMP WITH TIME ZONE)

### 10. `controls`
Maps detected threats, vulnerabilities, and incidents directly to formal Governance, Risk & Compliance (GRC) frameworks.
* `id` (UUID / Integer, Primary Key)
* `framework` (VARCHAR: e.g., `NIST CSF 2.0`, `PCI DSS v4.0.1`, `RBI Cyber Directions 2026`)
* `control_id` (VARCHAR: e.g., `PR.AA-03`, `10.3.4`, `Para 215`)
* `name` (VARCHAR)
* `description` (TEXT)
* `mapped_rule` (VARCHAR: references rule name in the Detection Engine)

