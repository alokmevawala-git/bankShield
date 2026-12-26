# 11 — Intrusion Detection & Prevention System (IDS/IPS) Active Defense

> **Phase 11 Technical Specification & Architecture**  
> Operational Component: **Perimeter Firewall Middleware & SOAR Auto-Mitigation Engine**

---

## 🎯 Executive Overview

Phase 11 introduces active threat containment to BankShield, transforming the platform from a purely passive monitoring system into a resilient **Active Defense Engine**.

The IDS/IPS vertical adds:
1. **Perimeter Firewall Middleware**: Sub-millisecond in-memory packet inspection dropping hostile traffic with `HTTP 403 Forbidden` (`SECURITY_QUARANTINE`).
2. **Advanced IDS Heuristics**: Dedicated detection modules for Remote Code Execution (RCE/Command Injection), Directory Traversal (LFI), and Vulnerability Scanners (Recon).
3. **SOAR Dynamic Auto-Quarantine**: Automatic firewall isolation when the accumulated risk of an address reaches 140 and at least two different events raised alerts. Addresses in `QUARANTINE_ALLOW_LIST` are never blocked. See [`RISK_DESIGN.md`](../improvement/RISK_DESIGN.md).
4. **Analyst SOC Console**: Dedicated React view for monitoring quarantined threat IPs, testing firewall rules in real-time, and performing 1-click ban/unban operations.

---

## 🏗️ Architecture & Data Flow

```
+-------------------------------------------------------------------------------+
| Inbound HTTP Request (Client IP)                                              |
+-------------------------------------------------------------------------------+
                                     │
                                     ▼
+-------------------------------------------------------------------------------+
| Perimeter IPS Middleware (app/core/middleware.py)                             |
|  - Checks thread-safe in-memory cache: IPSFirewallCache                       |
|  - Zero database latency overhead (< 0.1 ms)                                  |
+-------------------------------------------------------------------------------+
         │                                                       │
         │ (IP Quarantined)                                      │ (Clean IP)
         ▼                                                       ▼
+----------------------------------+   +----------------------------------------+
| HTTP 403 Forbidden               |   | FastAPI Routing & Ingestion Pipeline   |
| "SECURITY_QUARANTINE"            |   | (/api/v1/events, /auth, /banking)      |
+----------------------------------+   +----------------------------------------+
                                                                 │
                                                                 ▼
                                       +----------------------------------------+
                                       | Modular IDS Heuristics Engine          |
                                       |  • COMMAND_INJECTION_EXPLOIT (RCE)     |
                                       |  • PATH_TRAVERSAL_INDICATOR (LFI)      |
                                       |  • NETWORK_RECON_SCANNER (Scanners)    |
                                       |  • BRUTE_FORCE, SQLI, PRIVILEGE ABUSE  |
                                       +----------------------------------------+
                                                                 │
                                                                 ▼
                                       +----------------------------------------+
                                       | Entity risk, adds up over time         |
                                       | If >= 140 and 2+ events raised alerts  |
                                       +----------------------------------------+
                                                                 │
                                                                 ▼
                                       +----------------------------------------+
                                       | SOAR Auto-Quarantine (IPSService)      |
                                       |  • Inserts BlockedIP in PostgreSQL     |
                                       |  • Updates in-memory firewall cache    |
                                       |  • Emits AuditLog record               |
                                       |  • Attaches note to Incident ticket    |
                                       +----------------------------------------+
```

---

## 📦 Database Schema: `blocked_ips` Table

```sql
CREATE TABLE blocked_ips (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(45) UNIQUE NOT NULL,
    reason VARCHAR(255) NOT NULL,
    source_detection_id INTEGER REFERENCES detections(id),
    quarantined_by VARCHAR(100) NOT NULL DEFAULT 'SOAR-Auto-IPS',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW() NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX ix_blocked_ips_ip_address ON blocked_ips(ip_address);
CREATE INDEX ix_blocked_ips_is_active ON blocked_ips(is_active);
```

---

## 🛡️ Detection Heuristics Added

| Rule Name | Target Signatures | Severity | Confidence | Auto-Ban Trigger |
| :--- | :--- | :---: | :---: | :---: |
| `COMMAND_INJECTION_EXPLOIT` | `;`, `\|`, `&&`, `$()`, backticks, `/bin/sh`, python reverse shells | Critical | 0.95 | From the second alerting event |
| `PATH_TRAVERSAL_INDICATOR` | `../`, `..\`, `%2e%2e%2f`, `/etc/passwd`, `/etc/shadow`, `boot.ini` | High | 0.90 | When the address reaches the limit |
| `NETWORK_RECON_SCANNER` | `sqlmap`, `nmap`, `nikto`, `gobuster`, rapid 404 fuzzing clusters | High / Med | 0.85–0.95 | When the address reaches the limit |

---

## 📡 REST API Management (`/api/v1/ips`)

- `GET /api/v1/ips/blocked?active_only=true`: Query active firewall ban list.
- `POST /api/v1/ips/block`: Manual IP quarantine by Analyst / Admin.
- `DELETE /api/v1/ips/unblock/{ip_address}`: Manual release from firewall.
- `GET /api/v1/ips/status/{ip_address}`: Real-time firewall cache probe.

---

## 🌐 Which client address counts

The firewall uses the address that made the connection. It believes `X-Forwarded-For` only from the proxies in `TRUSTED_PROXIES`
(default: this machine), and reads it from the right, so a client cannot hide behind a made-up address or get someone else blocked.
`X-Real-IP` is ignored. If you put a proxy on another machine in front of BankShield, add its address to `TRUSTED_PROXIES` in
`backend/.env`, for example `TRUSTED_PROXIES=["10.0.0.5"]`, and give Uvicorn the same address in `FORWARDED_ALLOW_IPS`.

---

If the database is down, the last known block list stays in force and unknown clients pass (`docs/12-failure-policy.md`).

---

## 🧪 Simulation Scenario E: Remote Shell Exploit

Execute the automated end-to-end IDS/IPS simulation:
```bash
python scripts/sim_ids_ips.py
```
Or execute the master harness:
```bash
python scripts/run_all_simulations.py
```
Expected output:
1. Attacker (`198.51.100.77`) launches `; cat /etc/passwd` twice.
2. IDS triggers `COMMAND_INJECTION_EXPLOIT`.
3. The accumulated risk of the address passes 140, from two alerting events.
4. SOAR engine quarantines `198.51.100.77`.
5. Attacker follow-up HTTP requests receive instant `HTTP 403 Forbidden` (`SECURITY_QUARANTINE`).
6. Analyst unblocks IP via API/Console.

