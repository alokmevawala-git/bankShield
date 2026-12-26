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

Audit logs support **accountability and investigation**. Logins, incident changes and quarantine actions are recorded, and changes to the log are noticed (see *Tamper Evidence*). This is not non-repudiation: the server writes and signs the log, not the user.

### `audit_logs` Schema Specification

```sql
CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,               -- position in the chain, set by the application
    timestamp TIMESTAMPTZ DEFAULT NOW(),
    actor_username VARCHAR(50) NOT NULL,
    action VARCHAR(100) NOT NULL,
    resource VARCHAR(255) NOT NULL,
    result VARCHAR(20) NOT NULL,         -- 'SUCCESS', 'FAILURE', 'DENIED'
    ip_address VARCHAR(45) NOT NULL,
    details JSON,
    prev_hash VARCHAR(64) NOT NULL,      -- hash of the row before
    hash VARCHAR(64) NOT NULL            -- SHA-256 of all columns above
);
```

### Tracked Actions
* **Logins**: `AUTH_LOGIN` with result `SUCCESS` or `FAILURE`, and the other `AUTH_` actions (see `docs/04`)
* **Incidents**: `INCIDENT_AUTO_CREATED`, `INCIDENT_MERGED`, `INCIDENT_ESCALATED`, `INCIDENT_STATUS_TRANSITION`
* **Investigation**: `INCIDENT_NOTE_ADDED` (without the text of the note), `DETECTION_RESOLVED`
* **Quarantine**: `IPS_IP_QUARANTINED`, `IPS_IP_UNBLOCKED`
* **Refused requests**: `ACCESS_DENIED`, when the role of a logged-in user does not allow the request
* **The log itself**: `AUDIT_LOG_READ`, `AUDIT_LOG_CHECKED`, and `AUDIT_CHAIN_STARTED`, written once by the database upgrade

The record is saved together with the action, or before the answer is sent when somebody reads the log. If it cannot be written, nothing is done and nothing is shown.

Not recorded, on purpose: requests without a valid login (a stranger could fill the log; they are in the web server's log), and reading events, alerts and incidents (the console asks for them every 4 to 5 seconds). The Audit Trail page loads only when it is opened or "Check again" is clicked, so the log grows by two rows each time.

`ip_address` is the address the person's request came from. Before 2026-12-27 it was always 127.0.0.1 for status changes, and the blocked address for blocks made by hand; older rows keep those values. For automatic blocks it is still the blocked address.

---

## 3. Strict Security Rules for Audit Logging

> [!CAUTION]
> **Zero Credential Logging Policy**:
> * **NEVER** log raw passwords, hashed passwords, session cookies, JWT bearer tokens, or API secrets in the `details` JSONB column.
> * Always sanitize payloads before passing them to the logging service (e.g., redact `{"password": "***"}`).

### Tamper Evidence

A change to the log is not prevented, but it is noticed.

1. **Hash chain.** Each row stores a SHA-256 hash of its own columns plus the hash of the row before it. Changing, deleting, inserting or moving a row breaks the chain. All rows are chained in one place (`backend/app/models/audit.py`) when a transaction commits; a row that goes around it has no hash and is refused by the database. A lock keeps parallel writers in one chain.
2. **Signed digests outside the database.** Someone who can write to the database could calculate every hash again. So after each commit the application adds a signed line (Ed25519) to a file in `audit-digests/`: "I wrote rows 41 to 42, and row 42 has this hash". A rebuilt or shortened log no longer fits the file, and a row added directly in the database has no signature.
3. **Check.** `GET /api/v1/audit/verify` (manager and administrator only), the Audit Trail page and `python scripts/audit_log.py verify` give one of three results:

| Result | Meaning |
|---|---|
| `intact` | Every row is unchanged, in order and complete, and matches the signatures |
| `broken` | The log or the digest file was changed. Names the first row that is wrong |
| `unsigned` | The chain fits together, but some or all signatures are missing: no key, a lost digest file, a server that stopped right after a commit, or a row added from outside. Look at the rows, then `python scripts/audit_log.py accept` signs them and records that a person did so |

4. **Alarm.** The server runs this check by itself 10 seconds after its start and then every 10 minutes (`AUDIT_CHECK_MINUTES`, 0 switches it off). If the log is broken, not fully signed, or the check crashes, managers and administrators see a warning on every page of the console, and the server log gets one line (`AUDIT LOG BROKEN: ...`). The check looks twice before it reports a break. The warning stays until the server is restarted, even if someone changes the log back. Analysts are not told, because they may not read the log. The console asks `GET /api/v1/audit/status` every minute; this shows no rows and is not recorded.

The signing key is `AUDIT_SIGNING_KEY` in `backend/.env`, created by the setup scripts. It is never in the repository or the database. An auditor needs only the public key and a copy of the digest file: `python scripts/audit_log.py verify --public-key HEX --digests FILE`.

**What it cannot do**
* Someone who controls both this server and the signing key can forge the log. Someone who can change both the database and the digest file can cut off the newest rows in both. Copying the digest file to another machine regularly closes this for everything up to the last copy; BankShield does not do that by itself.
* Rows from before the upgrade are protected only from the upgrade on. The row `AUDIT_CHAIN_STARTED` says how many there are.
* It cannot tell whether an entry was true when it was written, and it does not notice actions that were never logged.
* A change is noticed at the next check, so up to about 10 minutes later. A change that is undone before the check stays unnoticed.
* Nobody gets an email or a message on the phone: someone must have the console open or read the server log. Whoever controls the server can stop the alarm; an outside check is `scripts/audit_log.py verify`, which ends with exit code 0 only if the log is intact.
* The result is in the memory of one server process and is lost at a restart. The first check after it finds a remaining break again.
* The key cannot be replaced: old signatures would no longer be valid. A database that is deleted and created again at the same address reports `broken` until its old file in `audit-digests/` is moved away.

**Cost** (development computer, PostgreSQL 16, one row per commit): a write takes 4.7 ms instead of 1.8 ms (median). With 8 writers at once, 313 instead of 884 rows per second, because rows are chained one at a time. Checking takes about 0.4 s for 1,500 rows and 2.5 s for 10,000, and grows with the log. The automatic check reads the whole log each time, so with a very large log it runs less often and never takes more than about 5% of the time.

Not done: revoking `UPDATE` and `DELETE` on `audit_logs` for the application's database user. It owns the table and could grant them back, so this needs a second database user.

