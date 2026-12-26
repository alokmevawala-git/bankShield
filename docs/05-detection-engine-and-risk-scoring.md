# 05 - Security Event Model, Detection Engine & Risk Scoring

## 1. Normalized Security Event Model

To avoid building bespoke ingestion channels for each component, BankShield normalizes all system telemetry into a single, standardized JSON schema:

```json
{
  "timestamp": "2026-10-08T14:32:00Z",
  "source": "web",
  "event_type": "login_failed",
  "username": "demo_user",
  "source_ip": "10.0.2.15",
  "resource": "/login",
  "severity": "medium",
  "metadata": {
    "attempt_count": 3,
    "user_agent": "Mozilla/5.0 ...",
    "failure_reason": "invalid_password"
  }
}
```

### Supported Event Types
* `login_failed` / `login_success`: Authentication tracking
* `sql_syntax_anomaly`: Detected payload patterns in query parameters or request bodies
* `admin_action_executed`: Sensitive configuration or role modifications
* `funds_transferred`: Financial movements triggering threshold checks
* `unauthorized_access_attempt`: HTTP 401/403 events from unprivileged users

---

## 2. Detection Engine Architecture

The detection engine runs on every ingested event before the request is answered. If a rule crashes, the others still run (`docs/12`). It applies deterministic, rule-based heuristics against single events or rolling time windows.

```
+--------------------------------------------------------------+
|                     Detection Engine                         |
|                                                              |
| [Rule 1: Brute Force]         --> Count(login_failed) >= 5   |
| [Rule 2: SQLi Indicator]      --> Regex / Token Check        |
| [Rule 3: Privileged Abuse]    --> Actor != Authorized Policy |
| [Rule 4: Transaction Anomaly] --> Amount > Thresh OR Velocity|
+--------------------------------------------------------------+
```

### Detection Rule 1 — Brute Force Suspected
* **Heuristic**: Evaluates sliding time windows in PostgreSQL or Redis.
* **Condition**: $\ge 5$ failed login events targeting the same `username` or originating from the same `source_ip` within **2 minutes**.
* **Output**:
  * `rule_name`: `BRUTE_FORCE_SUSPECTED`
  * `severity`: `HIGH`
  * `confidence`: `0.95`
  * `description`: `"5 failed login attempts detected for account 'demo_user' within 120s from IP 10.0.2.15."`

### Detection Rule 2 — SQL Injection Indicator
* **Heuristic**: Inspects string parameters, path parameters, and request payloads against known SQL metacharacters and injection primitives.
* **Key Patterns**:
  * `' OR '1'='1`, `' OR 1=1 --`, `UNION SELECT`
  * Comments (`--`, `/* ... */`), stacked query delimiters (`; DROP TABLE`)
* **Output**:
  * `rule_name`: `SQL_INJECTION_INDICATOR`
  * `severity`: `HIGH`
  * `confidence`: `0.90`
  * `description`: `"SQL syntax anomaly and tautology signature detected in query parameter: 'id' on resource /api/accounts."`

### Detection Rule 3 — Privileged Access Abuse
* **Heuristic**: Evaluates administrative and system-level actions against user roles and baseline authorizations.
* **Condition**:
  * An administrator account executing bulk export or sensitive table mutations during off-hours, or
  * An analyst attempting to directly modify system credentials or bypass approval chains.
* **Output**:
  * `rule_name`: `PRIVILEGED_ACCESS_ABUSE`
  * `severity`: `CRITICAL`
  * `confidence`: `0.85`
  * `description`: `"User 'admin_dev' executed unauthorized user role promotion outside scheduled maintenance window."`

### Detection Rule 4 — Transaction Anomaly
* **Heuristic**: Compares transaction velocity and value against historical thresholds.
* **Condition**:
  * Single transfer exceeding high-value threshold (e.g., > \$10,000 for standard tier accounts), or
  * Rapid successive transfers (> 3 transfers in under 60 seconds from the same source account).
* **Output**:
  * `rule_name`: `TRANSACTION_ANOMALY`
  * `severity`: `MEDIUM` / `HIGH`
  * `confidence`: `0.80`
  * `description`: `"Rapid transfer velocity: 3 outbound transfers totaling $15,000 executed within 45s."`

---

## 3. Explainable Risk Scoring Engine

Unlike black-box risk engines, BankShield uses a **fully explainable, additive formula** normalized between **0 and 100**. This enables SOC analysts to understand exactly why an incident was marked critical.

### The Scoring Formula

$$\text{Risk Score} = \min\Big(100, \; w_{\text{sev}} + w_{\text{conf}} + w_{\text{crit}} + w_{\text{priv}} + w_{\text{freq}}\Big)$$

| Factor | Weight Range | Evaluation Criteria |
| :--- | :---: | :--- |
| **Event Severity ($w_{\text{sev}}$)** | 0 – 30 | `INFO` (0), `LOW` (10), `MEDIUM` (20), `HIGH` (25), `CRITICAL` (30) |
| **Detection Confidence ($w_{\text{conf}}$)** | 0 – 20 | Rule certainty: based on false-positive probability ($20 \times \text{confidence}$) |
| **Asset Criticality ($w_{\text{crit}}$)** | 0 – 20 | Target resource: e.g., Auth service / Core DB = 20, Public page = 5 |
| **User Privilege ($w_{\text{priv}}$)** | 0 – 15 | Role of actor: Admin = 15, Manager = 10, Analyst = 5, Anonymous = 0 |
| **Repetition / Velocity ($w_{\text{freq}}$)** | 0 – 15 | Frequency multiplier: repeated triggers over time increase score |

### Severity Mapping

| Normalized Score Range | Risk Level | Action Triggered |
| :---: | :---: | :--- |
| **0 – 29** | `LOW` | Logged as event; informational alert. |
| **30 – 59** | `MEDIUM` | Detection created; queued for scheduled review. |
| **60 – 84** | `HIGH` | Incident created with status `NEW`; triggers analyst triage. |
| **85 – 100** | `CRITICAL` | Incident created with status `NEW`; immediate priority banner in SOC UI. |

### Interview Evidence Storage
Each factor's contribution is stored directly in the `risk_scores` table alongside the incident. When asked:
> *"Why was this incident rated 88 (Critical)?"*

You can answer directly from the persisted record:
* Event Severity (`HIGH`): **25 pts**
* Detection Confidence (95%): **19 pts**
* Asset Criticality (Auth Server): **20 pts**
* User Privilege (Admin account involved): **15 pts**
* Repetition (Repeated attempts): **9 pts**
* **Total = 88 / 100 (CRITICAL)**

