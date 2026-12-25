# Phase 11: Intrusion Detection & Prevention System (IDS/IPS) Active Defense Vertical

> **Milestone**: Transform BankShield from passive monitoring into an active perimeter defense platform with zero-latency ASGI firewall middleware, deep signature heuristics (Path Traversal, Command Injection, Recon), automated SOAR IP quarantine (Risk $\ge 85$), and React SOC Console blocklist controls.  
> **Estimated Duration**: 3–4 hours  
> **Prerequisites**: Phases 01–10 completed, PostgreSQL running, all 20 tests passing.

---

## 🎯 Objectives & Deliverables

1. **Active Defense Data Model (`blocked_ips` Table)**: Persist quarantined threat actors with timestamps, dynamic TTL expiration, and incident associations.
2. **Perimeter IPS Firewall Middleware (`app/core/middleware.py`)**: Zero-latency ASGI middleware that intercepts all requests before route dispatch and drops quarantined IPs (`HTTP 403 Forbidden`).
3. **IDS Signature & Behavioral Heuristics (`app/detection/rules/`)**:
   - `rule_path_traversal.py`: Flags directory traversal (`../../etc/passwd`, `%2e%2e%2f`).
   - `rule_command_injection.py`: Flags OS shell injection (`; whoami`, `| cat`, `$(id)`).
   - `rule_network_recon.py`: Detects scanner tools (`nmap`, `nikto`, `sqlmap`, `dirbuster`) and endpoint sweeps.
4. **Automated Containment Engine (`app/services/ips_service.py`)**: Automatic quarantine trigger when an event's risk score reaches **CRITICAL (Score $\ge 85$)**, with tamper-proof audit trail emission.
5. **IPS Management API (`app/api/v1/ips.py`)**: Endpoints to list blocked IPs, manually ban threats, unblock IPs, and fetch IPS packet-drop statistics.
6. **React SOC Console View (`frontend/src/views/IpsView.jsx`)**: Active Defense & IPS tab featuring live quarantine tables, remaining TTL countdowns, and 1-click incident containment.
7. **Simulation Scenario E (`scripts/sim_ids_ips.py`)**: Automated attack simulation demonstrating real-time perimeter packet dropping.
8. **GRC Compliance Alignment**: Directly satisfies **PCI-DSS Requirement 11.4** (*"Intrusion-detection and/or intrusion-prevention techniques"*) and NIST CSF **RS.MI-1** (*"Incidents are contained"*).

---

## 🛡️ IDS / IPS Architecture Flow

```
                      [ External Traffic / Threat Probes ]
                                       │
                                       ▼
+─────────────────────────────────────────────────────────────────────────────+
|                         BANKSHIELD IPS FIREWALL                             |
|  1. Intercept client IP at ASGI application entrypoint                      |
|  2. Check in-memory fast cache & PostgreSQL `blocked_ips` table              |
|  3. Is IP active & unexpired in quarantine?                                 |
+──────────────────────────────────────┬──────────────────────────────────────+
                   │                   │
                  YES                  NO (Clean / Allowed)
                   ▼                   ▼
+──────────────────────────+   +──────────────────────────────────────────────+
| [DROP / 403 FORBIDDEN]   |   |           BANKSHIELD IDS INSPECTION          |
|  • Header: X-IPS-Action  |   |  • Inspect URI, Headers, Query, and Payload  |
|  • Instant rejection     |   |  • Signatures: Path Traversal, Command Inj,  |
|  • Zero controller load  |   |    Nmap Scanner User-Agents                  |
+──────────────────────────+   +──────────────────────┬───────────────────────+
                                                      │
                                                      ▼
+─────────────────────────────────────────────────────────────────────────────+
|                      RISK EVALUATION & SOAR CONTAINMENT                     |
|  • Multi-Factor Risk Calculation (0–100)                                    |
|  • IF Composite Risk Score ≥ 85 (CRITICAL) OR Auto-Block Flag:               |
|      ──► PUSH IP TO `blocked_ips` (30-Minute Quarantine)                    |
|      ──► EMIT AUDIT LOG: `IPS_AUTOMATED_BLOCK`                              |
|      ──► Subsequent requests from IP are instantly blocked by IPS!          |
+─────────────────────────────────────────────────────────────────────────────+
```

---

## 📋 Sub-Phases & Implementation Blueprint

### Phase 11.1: Data Layer & Persistence (`app/models/ips.py`)
Add the `blocked_ips` table to PostgreSQL:
```python
class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    reason = Column(String(255), nullable=False)
    detection_id = Column(Integer, ForeignKey("detections.id"), nullable=True)
    severity = Column(String(20), default="CRITICAL")
    blocked_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)  # Null = permanent ban
    is_active = Column(Boolean, default=True, index=True)
    blocked_by = Column(String(50), default="system:ips_engine")  # or analyst username
```

---

### Phase 11.2: IPS Perimeter Firewall Middleware (`app/core/middleware.py`)
Intercept requests before reaching routers:
```python
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

class IPSFirewallMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        
        # Fast memory check or DB lookup
        if is_ip_blocked(client_ip):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "Access Denied by BankShield IPS",
                    "detail": "Your IP address has been quarantined due to hostile traffic signatures.",
                    "action": "BLOCKED"
                },
                headers={"X-BankShield-IPS-Action": "BLOCKED"}
            )
        return await call_next(request)
```

---

### Phase 11.3: IDS Heuristic Signatures (`app/detection/rules/`)
1. **`rule_path_traversal.py`**:
   - Inspects for `(?i)(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|win\.ini|boot\.ini)`.
   - Severity: `HIGH`, Confidence: `0.92`.
2. **`rule_command_injection.py`**:
   - Inspects for `(?i)(;\s*(?:whoami|id|uname|cat|ls|dir|net user)|\|\s*(?:sh|bash|powershell)|\bcurl\b.*\|\s*sh)`.
   - Severity: `CRITICAL`, Confidence: `0.95`.
3. **`rule_network_recon.py`**:
   - Detects User-Agents containing `nmap`, `nikto`, `masscan`, `dirbuster`, `wpscan` or rapid 404 endpoint fuzzing.
   - Severity: `HIGH`, Confidence: `0.90`.

---

### Phase 11.4: SOAR Automated Containment Service (`app/services/ips_service.py`)
- Automatically quarantines the IP address if:
  - Detection rule is `COMMAND_INJECTION_DETECTED` or `PATH_TRAVERSAL_DETECTED`.
  - Or Calculated Composite Risk Score $\ge 85.0$ (`CRITICAL`).
- Emits non-repudiation audit entry: `action: "IPS_AUTO_QUARANTINE"`, `result: "SUCCESS"`.

---

### Phase 11.5: IPS Management API (`app/api/v1/ips.py`)
- `GET /api/v1/ips/blocked`: Returns list of currently quarantined and permanently banned IPs.
- `POST /api/v1/ips/quarantine`: Analyst/Manager manual quarantine trigger.
- `DELETE /api/v1/ips/unblock/{ip}`: Remove an IP from quarantine.
- `GET /api/v1/ips/stats`: Summary of blocked attempts and active bans.

---

### Phase 11.6: React SOC Console "Active Defense & IPS" View (`frontend/src/views/IpsView.jsx`)
- Dedicated **Active Defense & IPS** tab in top navigation.
- Live blocklist table with: IP Address, Reason, Severity, Remaining TTL, and 1-Click "Unban" button.
- "Quarantine IP Now" action directly from the Incident Inspector modal.

---

### Phase 11.7: Simulation Scenario E (`scripts/sim_ids_ips.py`)
1. Sends malicious Command Injection and Path Traversal payloads to `/api/v1/events`.
2. System calculates risk score $= 92.5$ $\rightarrow$ Triggers automated IPS block for IP `203.0.113.200`.
3. Subsequent requests from `203.0.113.200` are instantly dropped with `HTTP 403 Forbidden` (`X-BankShield-IPS-Action: BLOCKED`).
4. Logs and evidence output to `evidence/scenarios/scenario_e_ids_ips.log`.

---

## ✅ Phase 11 Verification Milestones

- [ ] `blocked_ips` table exists in PostgreSQL.
- [ ] Direct Command Injection probe triggers `COMMAND_INJECTION_DETECTED` detection.
- [ ] IP is automatically added to `blocked_ips` with 30-minute expiration.
- [ ] Follow-up HTTP requests from the offending IP receive instant `403 Forbidden` from IPS middleware.
- [ ] Analyst unblocks the IP via the React SOC Console or `DELETE /api/v1/ips/unblock/{ip}`.
- [ ] All automated Pytest test cases pass in `backend/tests/test_ids_ips.py`.

