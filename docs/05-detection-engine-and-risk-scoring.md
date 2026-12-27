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

### Limits for event senders

| Limit | Value | Answer |
|---|---|---|
| Request body, every endpoint | 64 KB (`MAX_BODY_BYTES`) | 413 |
| Field lengths | The column sizes, for example 50 for `username` and 255 for `resource` | 422 |
| Values | No NUL characters, half surrogate pairs, NaN or Infinity; at most 10 levels deep; `severity` from the fixed list | 422 |
| Events per sender address | 100 per second on average, 200 at once (`INGEST_RATE_PER_SECOND`, `INGEST_BURST`; 0 switches it off) | 429 with `Retry-After` |

- Before these limits, one malformed event made the console's event list fail with HTTP 500, and a 1 MB event took 2 s of rule checks.
- 429 means "not stored, send it again". The demo bank waits and resends, so a burst arrives late but complete, until its queue of
  10,000 events is full. 413 and 422 are final; the server logs which field was wrong, never its content.
- The limit is per address, so someone who stole the token and uses it elsewhere cannot use up the bank's share. It is kept in
  memory, for one server process.
- The demo bank refuses requests that it could not report in full (path, query and user agent over 8 KB together, or more than 100
  parameters) with HTTP 414. The event then holds the first and last 500 characters of the query, unless it seems to hold a secret.
  Otherwise an attacker could hide a payload behind padding.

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

### Path Traversal and Directory Probing (changed in P8)
* `PATH_TRAVERSAL_INDICATOR` finds `../` in several spellings, absolute server paths (`/etc/...`, `/var/log/...`, `C:\inetpub\...`) and names of a server's own files (`nginx.conf`, `.ssh/...`, `php.ini`). The patterns were widened from the training split and general knowledge: 21 of 24 validation samples are found (13 before), and no ordinary text of the corpus is flagged.
* It does not evaluate shell text such as `/???/p?sswd`. That is a limit of every rule here that reads text.
* `NETWORK_RECON_FUZZING` alerts on a sensitive name (`.env`, `.git`, `actuator` and others) when the address sent 5 or more requests in the 3 minutes before. It counts from the time of the event, so late events are counted correctly. Tests: `backend/tests/test_directory_probing.py`.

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

---

## Untrusted Text and Dates

Attackers choose much of what an event says. The tests in `backend/tests/test_poisoning.py` try to use that against the platform. The first four worked on PostgreSQL before P6.5. The forged log entry was shown with a direct call to the logger; no request that reaches it was found. The missing defence in the last row was found by reading.

| Attack | What happened | Now |
| :--- | :--- | :--- |
| Hide a payload in a list, an object, a parameter name or the user name | The payload rules did not see it | They read all text of an event, at any depth |
| One event dated 2099 | Risk points fade relative to the newest event, so all later alerts on that address counted for nothing and it was never blocked | A date more than 5 minutes ahead or 5 years back is replaced by the time of arrival; the claimed one is kept as `bankshield.claimed_time` |
| One event dated in the year 9999 | The event list failed for every analyst | As above |
| Log in with a name that is too long or holds a NUL character | HTTP 500 and no audit record | 401 like any other name, and recorded with hidden characters written out |
| Line breaks or terminal codes in text that reaches the server log | Forged log entries | Hidden characters are written out (`\x0a`), and the lines of a traceback are marked |
| Invisible or direction-changing characters in names | `admin` and a copy with an invisible character looked the same | The console shows them, for example `admin⟨U+200B⟩` |
| HTML in any field | Nothing, React does not run it | Checked in the browser |
| `X-Forwarded-For` sent to the demo bank from the same computer | The attacker chose the address in the event | The bank ignores the header |

Limits:
- A wrong date within the allowed range is believed, for example from a sender whose clock is hours behind.
- An address that five or more people used while logged in (within 30 days) is not blocked automatically, because it may be an office. An attacker with five accounts can use that. The incident is still opened, and unless five people logged in within the last day, a note says that the address was spared.
- For that count, BankShield trusts the sender: a user name in an event must mean that the session was checked. Failed logins and password resets are not counted, because anyone can type a name there. The demo bank reports a login that crashes as a failed one for the same reason.
- Anyone can raise another user's risk by failing logins with that name. It can open a ticket but never blocks.
