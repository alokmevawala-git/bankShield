# 06 - Incident Response & Audit Logging

## 1. Incident Response Lifecycle

BankShield establishes a formal state-machine workflow modeled after industry standard incident handling frameworks (NIST SP 800-61 / SANS PICERL):

```mermaid
stateDiagram-v2
    [*] --> NEW : Detection engine creates incident
    NEW --> TRIAGED : Analyst reviews & validates alert
    TRIAGED --> INVESTIGATING : Analyst examines logs, IPs, timeline
    INVESTIGATING --> CONTAINED : Temporary block / credential rotation
    CONTAINED --> RESOLVED : Threat mitigated & root cause addressed
    RESOLVED --> CLOSED : Manager approves closure & post-incident notes
    CLOSED --> [*]
```

### Stage Definitions & Responsibilities

1. **`NEW`**: Automatically spawned when a detection's calculated risk score meets or exceeds the incident threshold ($\ge 60$). Unassigned.
2. **`TRIAGED`**: Assigned analyst acknowledges the ticket, verifies it is not a false positive, and confirms the incident scope.
3. **`INVESTIGATING`**: The analyst correlates associated `security_events`, queries IP history, and documents chronological findings in `analyst_notes`.
4. **`CONTAINED`**: Containment actions enacted (e.g., locking compromised banking accounts, revoking session tokens, or firewall/IP throttling).
5. **`RESOLVED`**: Vulnerability or abuse vector patched, systems restored to normal state, and preliminary post-mortem completed.
6. **`CLOSED`**: Final sign-off provided by a `manager` or `administrator`, verifying all audit trails and compliance annotations are complete.

---

## 2. Audit Logging Specification

Audit logs ensure **accountability, non-repudiation, and forensic integrity**. Every administrative modification, security-relevant transition, and authentication outcome is permanently recorded.

### `audit_logs` Schema Specification

```sql
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id UUID REFERENCES users(id),
    action VARCHAR(64) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(128) NOT NULL,
    source_ip INET NOT NULL,
    result VARCHAR(16) NOT NULL, -- 'SUCCESS', 'FAILURE', 'DENIED'
    details JSONB
);
```

### Key Tracked Actions
* **Authentication**: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `PASSWORD_RESET`
* **RBAC & Admin**: `USER_CREATED`, `ROLE_MODIFIED`, `PERMISSION_DENIED`, `CONFIG_CHANGED`
* **Incident Workflow**: `INCIDENT_STATUS_TRANSITION`, `ANALYST_NOTE_ADDED`, `INCIDENT_CLOSED`
* **Detection & Rules**: `DETECTION_RULE_UPDATED`, `SUPPRESSION_RULE_ADDED`

---

## 3. Strict Security Rules for Audit Logging

> [!CAUTION]
> **Zero Credential Logging Policy**:
> * **NEVER** log raw passwords, hashed passwords, session cookies, JWT bearer tokens, or API secrets in the `details` JSONB column.
> * Always sanitize payloads before passing them to the logging service (e.g., redact `{"password": "***"}`).

### Tamper-Resistance Best Practices
* **Append-Only Access**: The backend application database user should only possess `SELECT` and `INSERT` privileges on `audit_logs`, with `UPDATE` and `DELETE` explicitly revoked:
  ```sql
  REVOKE UPDATE, DELETE ON audit_logs FROM bankshield_user;
  ```
* **Sequential Integrity**: Timestamps use UTC (`TIMESTAMPTZ`) sourced from database server time (`NOW()`), preventing client-side timestamp spoofing.

