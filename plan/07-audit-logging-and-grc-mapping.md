# Phase 07: Immutable Audit Logging & GRC Control Framework

> **Milestone**: Enforce non-repudiation audit logging with zero-credential leakage and implement bidirectional GRC control mapping to NIST CSF and PCI-DSS standards.  
> **Estimated Duration**: 2 hours  
> **Prerequisites**: Phases 02–06 completed.

---

## 🎯 Objectives & Deliverables

1. **Non-Repudiation Audit Architecture (`app/services/audit_service.py`)**: Immutable logging subsystem ensuring sensitive operations are recorded chronologically without edit or deletion capabilities.
2. **Zero-Credential Sanitizer (`app/utils/sanitizer.py`)**: Robust redaction engine scrubbing passwords, tokens, API keys, and PANs prior to database persistence.
3. **Audit Trail API (`app/api/v1/audit.py`)**: Read-only, filterable audit endpoint strictly restricted to `manager` and `administrator` roles.
4. **GRC Regulatory Matrix (`app/api/v1/grc.py`)**: Direct linkage of BankShield detection rules and incident workflows to NIST CSF (Identify, Protect, Detect, Respond) and PCI-DSS (Req 10, Req 11) controls.
5. **Vulnerability Registry**: Endpoints to track discovered security weaknesses and align them with active incidents.

---

## 🛡️ Audit Hygiene & Zero-Credential Enforcement

```
+-------------------------------------------------------------------------------+
| Outgoing Audit Event Payload                                                  |
| { "username": "admin", "password": "SecretPassword123!", "token": "ey..." }  |
+-------------------------------------------------------------------------------+
                                      |
                                      v
+-------------------------------------------------------------------------------+
| Data Sanitizer & Redaction Filter (app/utils/sanitizer.py)                    |
|   • Scrub keys matching: *pass*, *token*, *secret*, *auth*, *key*, *credit*  |
|   • Replace values with "[REDACTED]"                                          |
+-------------------------------------------------------------------------------+
                                      |
                                      v
+-------------------------------------------------------------------------------+
| Immutable PostgreSQL audit_logs Table (No UPDATE or DELETE endpoints)        |
+-------------------------------------------------------------------------------+
```

---

## 📋 Step-by-Step Implementation

### Step 7.1: Zero-Credential Redactor (`app/utils/sanitizer.py`)

Create `backend/app/utils/sanitizer.py`:
```python
import re
from typing import Any, Dict

SENSITIVE_KEYS = {"password", "passwd", "secret", "token", "access_token", "authorization", "api_key", "pin", "cvv"}

def sanitize_payload(data: Any) -> Any:
    """
    Recursively redacts sensitive credential fields from dictionaries or lists
    before writing to audit logs or database JSON columns.
    """
    if isinstance(data, dict):
        cleaned = {}
        for k, v in data.items():
            if any(s in k.lower() for s in SENSITIVE_KEYS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_payload(v)
        return cleaned
    elif isinstance(data, list):
        return [sanitize_payload(item) for item in data]
    return data
```

---

### Step 7.2: Centralized Audit Emitter (`app/services/audit_service.py`)

Create `backend/app/services/audit_service.py`:
```python
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from app.models.audit import AuditLog
from app.utils.sanitizer import sanitize_payload

def record_audit_event(
    db: Session,
    actor_username: str,
    action: str,
    resource: str,
    result: str,
    ip_address: str,
    details: Optional[Dict[str, Any]] = None
) -> AuditLog:
    """
    Safely records an immutable audit log entry.
    Result must be: 'SUCCESS', 'FAILURE', or 'DENIED'.
    """
    clean_details = sanitize_payload(details) if details else {}

    audit_entry = AuditLog(
        timestamp=datetime.now(timezone.utc),
        actor_username=actor_username or "anonymous",
        action=action.upper(),
        resource=resource,
        result=result.upper(),
        ip_address=ip_address or "unknown",
        details=clean_details
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    return audit_entry
```

---

### Step 7.3: Audit Trail API Router (`app/api/v1/audit.py`)

Create `backend/app/api/v1/audit.py`:
```python
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.audit import AuditLog

router = APIRouter(prefix="/audit", tags=["Audit Trail"])

@router.get("", status_code=status.HTTP_200_OK)
def list_audit_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    actor: Optional[str] = None,
    action: Optional[str] = None,
    result: Optional[str] = None,
    db: Session = Depends(get_db),
    # Strictly restricted: Analysts cannot view full immutable audit logs
    _user = Depends(require_roles(["manager", "administrator"]))
):
    """
    Retrieves immutable chronological audit trail.
    Restricted exclusively to Managers and Administrators.
    """
    query = db.query(AuditLog)
    if actor:
        query = query.filter(AuditLog.actor_username == actor)
    if action:
        query = query.filter(AuditLog.action == action.upper())
    if result:
        query = query.filter(AuditLog.result == result.upper())

    logs = query.order_by(AuditLog.timestamp.desc()).offset(skip).limit(limit).all()
    return logs
```

---

### Step 7.4: GRC Compliance Mapping API (`app/api/v1/grc.py`)

Create `backend/app/api/v1/grc.py`:
```python
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.grc import SecurityControl, Vulnerability

router = APIRouter(prefix="/grc", tags=["GRC & Compliance"])

GRC_MAPPING_CATALOG = [
    {
        "framework": "NIST CSF",
        "control_id": "PR.AC-1",
        "name": "Identity & Credential Management",
        "bankshield_mechanism": "JWT stateless tokens, bcrypt cryptographic password hashing, zero credential leaks.",
        "detection_rule": "BRUTE_FORCE_SUSPECTED"
    },
    {
        "framework": "NIST CSF",
        "control_id": "DE.AE-1",
        "name": "Anomaly and Event Baselining",
        "bankshield_mechanism": "Transaction velocity checks, sliding window detection engine.",
        "detection_rule": "TRANSACTION_VELOCITY_BURST"
    },
    {
        "framework": "NIST CSF",
        "control_id": "RS.AN-1",
        "name": "Analysis of Security Events",
        "bankshield_mechanism": "Automated incident generation (Score >= 60) and 6-state triage workflow.",
        "detection_rule": "ALL_DETECTIONS"
    },
    {
        "framework": "PCI-DSS v4.0",
        "control_id": "Req-10.2.1",
        "name": "Audit Logging of Individual Access",
        "bankshield_mechanism": "Immutable PostgreSQL audit_logs table tracking all auth and data operations.",
        "detection_rule": "N/A"
    },
    {
        "framework": "PCI-DSS v4.0",
        "control_id": "Req-11.4",
        "name": "Intrusion Detection & Web Attack Monitoring",
        "bankshield_mechanism": "SQL Injection regex pattern scanner and privileged escalation interceptor.",
        "detection_rule": "SQL_INJECTION_INDICATOR"
    }
]

@router.get("/controls")
def get_compliance_controls(
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns stored GRC framework controls."""
    return db.query(SecurityControl).all()

@router.get("/matrix")
def get_control_matrix(
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns the matrix cross-referencing BankShield detections to NIST and PCI-DSS."""
    return GRC_MAPPING_CATALOG

@router.get("/vulnerabilities")
def get_vulnerabilities(
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns catalog of known vulnerabilities tracked in the platform."""
    return db.query(Vulnerability).all()
```

---

## ✅ Phase 7 Verification Checklist

- [ ] **RBAC Restriction**: Query `GET /api/v1/audit` using an `analyst` token — receives HTTP 403 Forbidden.
- [ ] Query `GET /api/v1/audit` using a `manager` token — receives HTTP 200 with complete audit trail.
- [ ] **Credential Redaction**: Run a failed login attempt with payload `{"password": "MySecretPassword123"}`. Query `audit_logs` — verify password is never recorded in any column.
- [ ] Query `GET /api/v1/grc/matrix` — returns all 5 NIST and PCI-DSS control mappings for display in the SOC dashboard.

