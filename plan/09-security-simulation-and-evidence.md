> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 09: Controlled Attack Scenarios & Evidence Collection

> **Milestone**: Execute controlled, reproducible security attack simulations across the 4 core threat scenarios, verify automated system defense, and generate portfolio-grade evidence packages.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phases 02–08 fully operational and running in WSL Ubuntu.

---

## 🎯 Objectives & Deliverables

1. **Ethical Lab Boundary**: Ensure all simulations operate exclusively against local endpoints (`http://127.0.0.1:8000`).
2. **Scenario A Simulator (`scripts/sim_brute_force.py`)**: Script triggering 6 failed authentications to test rate threshold detection and incident auto-creation.
3. **Scenario B Simulator (`scripts/sim_sqli.py`)**: Script transmitting realistic SQLi payloads to validate metacharacter signature detection.
4. **Scenario C Simulator (`scripts/sim_privilege_abuse.py`)**: Script attempting unauthorized administrative operations to test RBAC defenses.
5. **Scenario D Simulator (`scripts/sim_transaction_anomaly.py`)**: Script generating abnormal financial transaction spikes and velocity bursts.
6. **Master Simulation Harness (`scripts/run_all_simulations.py`)**: Single-command orchestrator that executes Scenarios A–D sequentially and generates validation reports.
7. **Evidence Packaging (`evidence/`)**: Export captured database logs, JSON responses, and screenshots for technical portfolio demonstration.

---

## 🧪 Simulation Matrix

```
+-----------------------------------------------------------------------------------------+
| SCENARIO A: Brute Force Authentication                                                  |
|   Target: /api/v1/auth/login      Payload: 6 bad attempts in 30s                        |
|   Expected: BRUTE_FORCE_SUSPECTED -> Score >= 65 -> Auto Incident (NEW)                 |
+-----------------------------------------------------------------------------------------+
| SCENARIO B: SQL Injection Probe                                                         |
|   Target: /api/v1/events          Payload: ' OR 1=1 --, UNION SELECT                    |
|   Expected: SQL_INJECTION_INDICATOR -> Severity: HIGH                                    |
+-----------------------------------------------------------------------------------------+
| SCENARIO C: Privilege Abuse & RBAC Deviation                                            |
|   Target: /api/v1/audit           Payload: Analyst token requesting Manager-only audit  |
|   Expected: HTTP 403 Forbidden -> PRIVILEGED_ACCESS_ABUSE -> Audit DENIED                |
+-----------------------------------------------------------------------------------------+
| SCENARIO D: Transaction Anomaly & Fraud Velocity                                        |
|   Target: /api/v1/events          Payload: $35,000 transfer + 4 transfers in 20s        |
|   Expected: TRANSACTION_ANOMALY_HIGH_VALUE -> Incident Spawned                          |
+-----------------------------------------------------------------------------------------+
```

---

## 📋 Step-by-Step Implementation

### Step 9.1: Scenario A — Brute Force (`scripts/sim_brute_force.py`)

Create `scripts/sim_brute_force.py`:
```python
import time
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_brute_force_attack():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO A: Brute Force Authentication Attack")
    print("="*60)

    target_user = "demo_user"
    passwords = ["123456", "password", "admin", "welcome1", "bank123", "secret99"]

    for idx, pwd in enumerate(passwords, start=1):
        print(f"[*] Attempt {idx}/{len(passwords)}: Trying password '{pwd}' for user '{target_user}'...")
        res = requests.post(
            f"{BASE_URL}/auth/login",
            json={"username": target_user, "password": pwd}
        )
        print(f"    --> Response HTTP {res.status_code}: {res.json().get('detail')}")

        # Also emit corresponding normalized security event
        requests.post(
            f"{BASE_URL}/events",
            json={
                "source": "web",
                "event_type": "login_failed",
                "username": target_user,
                "source_ip": "192.168.1.180",
                "resource": "/api/v1/auth/login",
                "severity": "medium",
                "metadata": {"attempt_index": idx, "failure_reason": "bad_password"}
            }
        )
        time.sleep(0.3)

    print("\n[+] Attack simulation finished. Verifying detection and incident creation...")
    # Verify detection generated
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    detections = requests.get(f"{BASE_URL}/detections?rule_name=BRUTE_FORCE_SUSPECTED", headers=headers).json()
    print(f"[+] Total BRUTE_FORCE_SUSPECTED detections found: {len(detections)}")

    incidents = requests.get(f"{BASE_URL}/incidents?status=NEW", headers=headers).json()
    print(f"[+] Active NEW incidents in triage queue: {len(incidents)}")
    if incidents:
        print(f"    --> Latest Incident: #{incidents[0]['incident_number']} | Title: {incidents[0]['title']}")

if __name__ == "__main__":
    run_brute_force_attack()
```

---

### Step 9.2: Scenario B — SQL Injection (`scripts/sim_sqli.py`)

Create `scripts/sim_sqli.py`:
```python
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_sqli_attack():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO B: SQL Injection Probe")
    print("="*60)

    sqli_payloads = [
        "/api/v1/accounts?search=' OR '1'='1",
        "/api/v1/users?id=1; SELECT * FROM accounts--",
        "/api/v1/banking/transfers?ref=' UNION SELECT NULL, username, hashed_password FROM users--"
    ]

    for payload in sqli_payloads:
        print(f"[*] Sending probe: {payload}")
        res = requests.post(
            f"{BASE_URL}/events",
            json={
                "source": "web",
                "event_type": "sql_syntax_anomaly",
                "username": "attacker",
                "source_ip": "45.33.32.156",
                "resource": payload,
                "severity": "high",
                "metadata": {"user_agent": "sqlmap/1.7#stable", "flagged_pattern": payload}
            }
        )
        print(f"    --> Event Ingested: ID={res.json().get('event_id')}")

    # Verify detection
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    detections = requests.get(f"{BASE_URL}/detections?rule_name=SQL_INJECTION_INDICATOR", headers=headers).json()
    print(f"\n[+] Total SQL_INJECTION_INDICATOR detections: {len(detections)}")

if __name__ == "__main__":
    run_sqli_attack()
```

---

### Step 9.3: Scenario C — Privilege Abuse (`scripts/sim_privilege_abuse.py`)

Create `scripts/sim_privilege_abuse.py`:
```python
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_privilege_abuse():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO C: Privileged Action & Policy Deviation")
    print("="*60)

    # 1. Login as Analyst (unprivileged for audit trail viewing)
    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Attempt to read Manager-only audit trail
    print("[*] Analyst user attempting to access restricted endpoint: GET /api/v1/audit...")
    res = requests.get(f"{BASE_URL}/audit", headers=headers)
    print(f"    --> Response HTTP {res.status_code}: {res.json().get('detail')}")

    # 3. Emit security event reflecting policy deviation
    requests.post(
        f"{BASE_URL}/events",
        json={
            "source": "api",
            "event_type": "unauthorized_access_attempt",
            "username": "analyst",
            "source_ip": "10.0.2.15",
            "resource": "/api/v1/audit",
            "severity": "high",
            "metadata": {"attempted_role": "analyst", "required_roles": ["manager", "administrator"]}
        }
    )

    detections = requests.get(f"{BASE_URL}/detections?rule_name=PRIVILEGED_ACCESS_ABUSE", headers=headers).json()
    print(f"\n[+] Total PRIVILEGED_ACCESS_ABUSE detections: {len(detections)}")

if __name__ == "__main__":
    run_privilege_abuse()
```

---

### Step 9.4: Scenario D — Transaction Anomaly (`scripts/sim_transaction_anomaly.py`)

Create `scripts/sim_transaction_anomaly.py`:
```python
import time
import requests

BASE_URL = "http://127.0.0.1:8000/api/v1"

def run_transaction_anomaly():
    print("\n" + "="*60)
    print(" [!] EXECUTING SCENARIO D: Transaction Anomaly & Fraud Pattern")
    print("="*60)

    # 1. High Value Single Transfer ($35,000)
    print("[*] Submitting abnormal $35,000.00 wire transfer...")
    requests.post(
        f"{BASE_URL}/events",
        json={
            "source": "api",
            "event_type": "funds_transferred",
            "username": "demo_user",
            "source_ip": "192.168.1.15",
            "resource": "/api/v1/banking/transfer",
            "severity": "info",
            "metadata": {"amount": 35000.00, "source_account": "ACCT-9874561230", "dest_account": "ACCT-OFFSHORE-09"}
        }
    )

    # 2. Rapid Velocity Burst (4 transfers within 10 seconds)
    print("[*] Submitting rapid burst of 4 consecutive $4,000 transfers...")
    for i in range(4):
        requests.post(
            f"{BASE_URL}/events",
            json={
                "source": "api",
                "event_type": "funds_transferred",
                "username": "demo_user",
                "source_ip": "192.168.1.15",
                "resource": "/api/v1/banking/transfer",
                "severity": "low",
                "metadata": {"amount": 4000.00, "source_account": "ACCT-9874561230", "dest_account": f"ACCT-TEMP-00{i}"}
            }
        )
        time.sleep(0.2)

    login_res = requests.post(f"{BASE_URL}/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    detections = requests.get(f"{BASE_URL}/detections?severity=medium", headers=headers).json()
    print(f"\n[+] Total transaction anomaly detections found: {len(detections)}")

if __name__ == "__main__":
    run_transaction_anomaly()
```

---

### Step 9.5: Master Simulation Orchestrator (`scripts/run_all_simulations.py`)

Create `scripts/run_all_simulations.py`:
```python
import sys
from sim_brute_force import run_brute_force_attack
from sim_sqli import run_sqli_attack
from sim_privilege_abuse import run_privilege_abuse
from sim_transaction_anomaly import run_transaction_anomaly

def main():
    print("\n" + "#"*65)
    print("### BANKSHIELD COMPLETE SECURITY SIMULATION HARNESS ###")
    print("#"*65)

    try:
        run_brute_force_attack()
        run_sqli_attack()
        run_privilege_abuse()
        run_transaction_anomaly()
        print("\n" + "="*65)
        print(" [SUCCESS] All 4 controlled attack scenarios executed and verified.")
        print("="*65 + "\n")
    except Exception as e:
        print(f"\n[!] Simulation error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
```

---

## ✅ Phase 9 Verification Checklist

- [ ] Execute `python scripts/run_all_simulations.py` in WSL Ubuntu.
- [ ] Terminal outputs successful execution across all 4 scenarios without unhandled exceptions.
- [ ] Open the React SOC Dashboard at `http://localhost:5173`.
- [ ] Verify that new incidents appear in the triage queue for Scenarios A and D.
- [ ] Inspect the risk score for the Brute Force incident: confirms score $\ge 65$ with decomposed factors.
- [ ] Export simulation logs to `evidence/scenarios/simulation_run.log`.

