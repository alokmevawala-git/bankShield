# 08 - Controlled Security Testing & Evidence Collection

> **Original plan of the first build.** The scenarios run as `scripts/run_all_simulations.py`, which sends finished events. The tests of the thesis are in `lab/README.md` (event-level lab) and `attacks/README.md` (live, only in the isolated VM).

## Ethical Testing & Lab Scope

> [!WARNING]
> All security testing **MUST** be performed exclusively against your own local BankShield lab running on `127.0.0.1` or inside your isolated virtual machine. Never target external systems, shared networks, or third-party infrastructure.

---

## The 4 Core Testing Scenarios

Demonstrate end-to-end functionality by generating controlled attack traffic across four distinct threat vectors:

### Scenario A — Brute Force Authentication Attack
* **Objective**: Validate event ingestion, rate-threshold detection, risk score calculation, and incident creation.
* **Execution**:
  * Execute a script sending 6 failed login attempts against `/api/v1/auth/login` within 60 seconds using incorrect passwords for `demo_user`.
* **Expected System Behavior**:
  1. Six `login_failed` events stored in `security_events`.
  2. `BRUTE_FORCE_SUSPECTED` detection rule fires.
  3. Risk engine calculates a score $\ge 65$ (`HIGH` risk).
  4. An incident is automatically created in `NEW` status.
  5. Incident appears on the React SOC dashboard.

### Scenario B — SQL Injection Probe
* **Objective**: Validate input inspection heuristics and web attack detection.
* **Execution**:
  * Send simulated benign injection payloads (e.g., `' OR '1'='1`, `1; SELECT 1--`, `' UNION SELECT NULL--`) to account query endpoints or search parameters.
* **Expected System Behavior**:
  1. Input validation middleware or detection parser identifies SQL metacharacters.
  2. `SQL_INJECTION_INDICATOR` rule triggers with `HIGH` severity.
  3. `security_events` records the full URI, source IP, and flagged payload snippet.
  4. Audit log records the blocked/flagged request.

### Scenario C — Privileged Action & Policy Deviation
* **Objective**: Validate RBAC boundaries, administrative monitoring, and unauthorized escalation detection.
* **Execution**:
  * Test Case 1 (Authorized): Admin user performs expected configuration update. Verify `audit_logs` records `SUCCESS`.
  * Test Case 2 (Unauthorized/Abnormal): Non-admin user attempts admin route, or admin user performs high-risk role modification during simulated off-hours.
* **Expected System Behavior**:
  1. Unauthorized request receives HTTP 403 Forbidden.
  2. `PRIVILEGED_ACCESS_ABUSE` fires.
  3. Event logged in `audit_logs` with result `DENIED`.

### Scenario D — Transaction Anomaly & Fraud Pattern
* **Objective**: Validate behavioral anomaly detection on financial records.
* **Execution**:
  * Execute standard transactions (\$20, \$50) to demonstrate normal baseline behavior.
  * Immediately trigger an abnormal pattern: single transfer of \$25,000 or four rapid \$4,000 transfers in 30 seconds.
* **Expected System Behavior**:
  1. Transactions saved to `transactions` table.
  2. Velocity/threshold check flags abnormal volume.
  3. `TRANSACTION_ANOMALY_HIGH_VALUE` or `TRANSACTION_VELOCITY_BURST` fires.
  4. Incident generated with associated account ID and risk score breakdown.

---

## Evidence Package Structure

To make your portfolio stand out to technical interviewers and hiring managers, package the proof for each scenario into an evidence folder:

```
evidence/
├── scenario_a_brute_force/
│   ├── request.txt         # Raw HTTP request / curl command
│   ├── response.txt        # Raw API response payload
│   ├── detection.png       # Screenshot of detection firing in SOC UI
│   ├── incident.png        # Screenshot of created incident card
│   ├── audit-log.png       # Screenshot of audit log table
│   └── explanation.md      # Technical narrative of the scenario
├── scenario_b_sqli/
├── scenario_c_privilege_abuse/
└── scenario_d_transaction_anomaly/
```

### What to Document in `explanation.md`
For every scenario, document:
1. **What happened**: Detailed summary of the test event.
2. **What the system detected**: The exact rule that triggered.
3. **How risk was calculated**: Detailed breakdown of the score points (e.g., $30 + 23.75 + 20 + 15 = 88.75$).
4. **Recommended analyst actions**: Containment, eradication, and verification steps.
5. **Mapped Security Control**: Which NIST CSF, CIS, or PCI-DSS control governs this activity.

---

## Optional Security Tools

Install these tools **only after the core application is operational**:

* **Nmap (`sudo apt install -y nmap`)**:
  * Command: `nmap -sV 127.0.0.1`
  * Purpose: Port scanning and service version detection against local backend.
* **OWASP ZAP**:
  * Purpose: Automated web vulnerability scanner used to test API endpoints for security headers, injection, and broken access controls.
* **Suricata / Wazuh / OpenVAS (Optional Extensions)**:
  * Do not install these initially. They consume significant RAM and disk. Only add them if you plan to demonstrate a specific, concrete integration into the BankShield pipeline.

