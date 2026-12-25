> **Historical document.** This is the original WSL Ubuntu build guide. The project is now developed natively on Windows 11 (PowerShell) with live attacks in an isolated VM (see `improvement/PLAN.md`, phases P0 and P2b). Commands below that use WSL or `/home/alok/Project` are kept for reference only; use the relative repo root instead.

# Phase 10: Testing, QA Checklist & Portfolio Packaging

> **Milestone**: Build the automated Pytest suite, configure single-command startup scripts, perform full end-to-end verification, and prepare technical interview talking points.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phases 01–09 completed.

---

## 🎯 Objectives & Deliverables

1. **Automated Test Suite (`backend/tests/`)**: Implement comprehensive Pytest coverage spanning auth, telemetry, detection rules, risk scoring, and incident state transitions.
2. **Operational Runbooks (`scripts/`)**: Create single-command launch scripts for backend and frontend inside WSL Ubuntu.
3. **Comprehensive 17-Point QA Checklist**: Complete rigorous end-to-end audit of system integrity, secret hygiene, and RBAC boundaries.
4. **Technical Interview Talking Points**: Articulate architectural decisions ("Why No Docker?", "Why Deterministic Rules?", "Explainable Risk Scoring") with engineering precision.

---

## 📋 Step-by-Step Implementation

### Step 10.1: Automated Pytest Suite (`backend/tests/`)

Create `backend/tests/test_bankshield.py`:
```python
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core.security import verify_password, get_password_hash, create_access_token

client = TestClient(app)

def test_health_endpoint():
    """Verify backend and database connectivity."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"

def test_password_hashing():
    """Verify bcrypt salt, hashing, and verification."""
    password = "SuperSecurePassword123!"
    hashed = get_password_hash(password)
    assert hashed != password
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False

def test_auth_login_anti_enumeration():
    """Verify identical 401 response for bad password and unknown user."""
    # Bad password
    r1 = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "WrongPassword!"})
    assert r1.status_code == 401
    # Unknown user
    r2 = client.post("/api/v1/auth/login", json={"username": "non_existent_user_999", "password": "AnyPassword!"})
    assert r2.status_code == 401
    assert r1.json()["detail"] == r2.json()["detail"]

def test_telemetry_ingestion_and_validation():
    """Verify telemetry schema enforcement and persistence."""
    payload = {
        "source": "api",
        "event_type": "unit_test_probe",
        "username": "tester",
        "source_ip": "127.0.0.1",
        "resource": "/test",
        "severity": "info",
        "metadata": {"test": True}
    }
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "ingested"
    assert "event_id" in data

def test_rbac_boundary_enforcement():
    """Verify analyst receives 403 on manager-only audit endpoint."""
    login_res = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = client.get("/api/v1/audit", headers=headers)
    assert response.status_code == 403
```

Execute tests inside WSL Ubuntu (`backend/`):
```bash
cd /home/alok/Project/backend
source .venv/bin/activate
pytest tests/ -v
```

---

### Step 10.2: Single-Command Launch Scripts (`scripts/`)

Create `scripts/start_backend.sh`:
```bash
#!/bin/bash
set -e

echo "[*] Checking PostgreSQL service in WSL..."
sudo systemctl start postgresql

echo "[*] Activating Python virtual environment..."
cd /home/alok/Project/backend
source .venv/bin/activate

echo "[*] Starting FastAPI Backend on http://0.0.0.0:8000..."
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Create `scripts/start_frontend.sh`:
```bash
#!/bin/bash
set -e

echo "[*] Starting React + Vite Frontend on http://0.0.0.0:5173..."
cd /home/alok/Project/frontend
npm run dev -- --host 0.0.0.0
```

Create `scripts/start_all.sh`:
```bash
#!/bin/bash
set -e

echo "=========================================================="
echo " Starting BankShield Security Platform (WSL Ubuntu Edition)"
echo "=========================================================="

sudo systemctl start postgresql

# Start backend in background
/home/alok/Project/scripts/start_backend.sh &
BACKEND_PID=$!

# Start frontend in background
/home/alok/Project/scripts/start_frontend.sh &
FRONTEND_PID=$!

trap "echo '[*] Shutting down services...'; kill $BACKEND_PID $FRONTEND_PID; exit 0" SIGINT SIGTERM

echo "[+] Backend running at:  http://localhost:8000 (Docs: /api/v1/docs)"
echo "[+] Frontend running at: http://localhost:5173"
echo "[*] Press Ctrl+C to terminate all services."

wait
```

Make scripts executable in WSL:
```bash
chmod +x /home/alok/Project/scripts/*.sh
```

---

## 📋 Comprehensive 17-Point QA Checklist

Prior to presenting or committing to GitHub, audit every item:

| # | Check Item | Verification Command / Step | Status |
| :-: | :--- | :--- | :-: |
| **1** | Clean Backend Launch | `uvicorn app.main:app` starts without unhandled warnings | [ ] |
| **2** | Service Health Check | `GET /health` returns HTTP 200 with database connected | [ ] |
| **3** | PostgreSQL Connection Pool | Connection pooling handles concurrent traffic without dropping | [ ] |
| **4** | Valid User Login | Valid credentials return JWT with sub, role, and expiration | [ ] |
| **5** | Anti-Enumeration Protection | Bad password and nonexistent user return identical 401 | [ ] |
| **6** | RBAC Enforcement | Analyst receives HTTP 403 Forbidden on `/api/v1/audit` | [ ] |
| **7** | Telemetry Ingestion | Normalized JSON persists accurately into `security_events` | [ ] |
| **8** | Audit Trail Non-Repudiation | Sensitive actions generate audit logs; no DELETE/UPDATE APIs | [ ] |
| **9** | Zero-Credential Leakage | `SELECT * FROM audit_logs` contains zero plaintext passwords | [ ] |
| **10** | Brute Force Detection | $\ge 5$ failed logins in 2m triggers `BRUTE_FORCE_SUSPECTED` | [ ] |
| **11** | SQL Injection Rule | SQL metacharacters trigger `SQL_INJECTION_INDICATOR` | [ ] |
| **12** | Privilege Abuse Rule | Forbidden administrative attempts trigger detection | [ ] |
| **13** | Risk Score Explainability | 4 weights stored in `risk_scores` sum to 0–100 composite | [ ] |
| **14** | Incident Auto-Escalation | Detections with score $\ge 60$ automatically spawn `NEW` incident | [ ] |
| **15** | 6-State Incident Lifecycle | Analyst updates to `CONTAINED`; Manager required for `RESOLVED` | [ ] |
| **16** | React SOC Dashboard | All 9 views render live metrics and react to API changes | [ ] |
| **17** | Secret Hygiene & Git | `.env`, `.venv`, and `node_modules` strictly excluded in Git | [ ] |

---

## 🎤 Technical Interview Defense & Portfolio Guide

### Key Architectural Questions & Answers

#### Q1: "Why did you build BankShield directly on Ubuntu in WSL without Docker containers?"
> *"I deliberately chose a native Linux build to avoid the hypervisor-in-hypervisor overhead and artificial complexity of container networks during rapid development. Building on Ubuntu WSL2 mirrors bare-metal and EC2 Linux deployments: it required configuring Linux systemd, tuning PostgreSQL connection parameters, managing Python virtual environments, and working with native OS process management. This demonstrates foundational Linux systems administration and security engineering rather than relying on abstract container templates."*

#### Q2: "Why use a deterministic rule engine and explainable formula rather than an ML anomaly model?"
> *"In SOC operations and financial compliance (such as PCI-DSS Req 10 & 11), auditability and explainability are non-negotiable. Black-box machine learning models suffer from non-deterministic alert drift and high false-positive rates that create analyst fatigue. BankShield's risk scoring provides complete mathematical transparency: every alert decomposes cleanly into Base Severity ($W_{\text{sev}}$), Detection Confidence ($W_{\text{conf}}$), Asset Criticality ($W_{\text{asset}}$), and Actor Privilege ($W_{\text{actor}}$). An auditor or analyst can instantly inspect why an event scored 78.5 versus 45."*

#### Q3: "How does the platform ensure zero-credential logging?"
> *"Every audit-producing pipeline passes metadata through a recursive sanitization filter before SQL persistence. Sensitive keys (such as `password`, `token`, `secret`, `authorization`, `pan`) are scrubbed and replaced with `[REDACTED]`. Even during high-frequency brute-force attacks, the attacker's submitted passwords are never committed to disk, preventing secondary credential spills from audit logs."*

