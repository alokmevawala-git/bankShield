# Phase 05: Deterministic Detection Engine & Heuristics

> **Milestone**: Implement the deterministic rule-based Detection Engine, the 4 core threat heuristics (Brute Force, SQLi, Privilege Abuse, Transaction Anomaly), and alert dispatch.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phases 02–04 completed, security events ingesting into PostgreSQL.

---

## 🎯 Objectives & Deliverables

1. **Rule Evaluation Architecture (`app/detection/engine.py`)**: Central dispatcher that executes registered heuristics against incoming telemetry events.
2. **Rule 1 — Brute Force Suspected (`app/detection/rules/brute_force.py`)**: Sliding time-window detector flagging $\ge 5$ failed logins within 120 seconds.
3. **Rule 2 — SQL Injection Indicator (`app/detection/rules/sql_injection.py`)**: Regular expression and token inspection parser identifying SQLi primitives in request paths, query parameters, and payloads.
4. **Rule 3 — Privileged Access Abuse (`app/detection/rules/privilege_abuse.py`)**: Policy-deviation detector identifying unauthorized attempts against administrative boundaries.
5. **Rule 4 — Transaction Anomaly (`app/detection/rules/transaction_anomaly.py`)**: Behavioral financial detector catching volume spikes and rapid velocity bursts.
6. **Detections API Endpoints (`app/api/v1/detections.py`)**: Endpoints to list, filter, inspect, and manually acknowledge detection alerts.

---

## ⚙️ Detection Engine Architecture

```
+-------------------------------------------------------------------------------+
| Ingested Security Event (from /api/v1/events)                                 |
+-------------------------------------------------------------------------------+
                                      |
                                      v
+-------------------------------------------------------------------------------+
|                     Detection Engine Dispatcher                               |
|                                                                               |
|  ├── Rule 1: Brute Force Detector        (Count(login_failed) >= 5 in 120s)   |
|  ├── Rule 2: SQL Injection Detector      (Regex & SQL Token Metacharacters)   |
|  ├── Rule 3: Privileged Abuse Detector   (Role != Admin on Admin Resource)    |
|  └── Rule 4: Transaction Anomaly         (Amount > $10,000 or >3 in 60s)      |
+-------------------------------------------------------------------------------+
                                      |
                        Match Criteria Satisfied?
                                      |
                                     YES
                                      v
+-------------------------------------------------------------------------------+
| 1. INSERT INTO detections (rule_name, severity, confidence, event_id)         |
| 2. Hand-off to Risk Scoring Engine (Phase 06)                                 |
+-------------------------------------------------------------------------------+
```

---

## 📋 Step-by-Step Implementation

### Step 5.1: Detection Rule Base & Specifications

Create the 4 rules in `backend/app/detection/rules/`:

#### 1. Rule 1: Brute Force Detector (`app/detection/rules/brute_force.py`)
```python
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional, Dict, Any

from app.models.telemetry import SecurityEvent

WINDOW_SECONDS = 120
THRESHOLD_FAILED_ATTEMPTS = 5

def evaluate_brute_force(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    """
    Evaluates whether the incoming event triggers a Brute Force detection.
    Condition: >= 5 login_failed events within 120 seconds for the same username or IP.
    """
    if event.event_type != "login_failed":
        return None

    cutoff = event.timestamp - timedelta(seconds=WINDOW_SECONDS)

    # Count recent failed attempts by username or source_ip
    query = db.query(func.count(SecurityEvent.id)).filter(
        SecurityEvent.event_type == "login_failed",
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp <= event.timestamp
    )

    if event.username:
        count = query.filter((SecurityEvent.username == event.username) | (SecurityEvent.source_ip == event.source_ip)).scalar()
    else:
        count = query.filter(SecurityEvent.source_ip == event.source_ip).scalar()

    if count >= THRESHOLD_FAILED_ATTEMPTS:
        target = f"user '{event.username}'" if event.username else f"IP {event.source_ip}"
        return {
            "rule_name": "BRUTE_FORCE_SUSPECTED",
            "severity": "high",
            "confidence_score": 0.95,
            "description": f"{count} failed login attempts detected targeting {target} within {WINDOW_SECONDS}s from IP {event.source_ip}."
        }
    return None
```

#### 2. Rule 2: SQL Injection Detector (`app/detection/rules/sql_injection.py`)
```python
import re
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

SQLI_PATTERNS = [
    r"(?i)(\bunion\b.*\bselect\b)",
    r"(?i)('\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+)",
    r"(?i)('\s*(?:or|and)\s*[\w\d_]+\s*=\s*[\w\d_]+)",
    r"(?i)(--|#|/\*).*",
    r"(?i)(\bselect\b.*\bfrom\b)",
    r"(?i)(\bexec\b|\bdrop\b\s+table|\binsert\b\s+into|\bdelete\b\s+from)",
    r"(?i)(\bsleep\(\d+\)|\bbenchmark\(\d+,)"
]

COMPILED_PATTERNS = [re.compile(p) for p in SQLI_PATTERNS]

def evaluate_sql_injection(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Inspects URL resource path and metadata payload snippets for SQL injection signatures.
    """
    targets_to_inspect = [event.resource]

    if event.metadata_json and isinstance(event.metadata_json, dict):
        for v in event.metadata_json.values():
            if isinstance(v, str):
                targets_to_inspect.append(v)

    matched_pattern = None
    matched_text = ""

    for target in targets_to_inspect:
        for pattern in COMPILED_PATTERNS:
            match = pattern.search(target)
            if match:
                matched_pattern = pattern.pattern
                matched_text = match.group(0)[:40]
                break
        if matched_pattern:
            break

    if matched_pattern or event.event_type == "sql_syntax_anomaly":
        return {
            "rule_name": "SQL_INJECTION_INDICATOR",
            "severity": "high",
            "confidence_score": 0.90,
            "description": f"SQL injection signature matched: '{matched_text or 'syntax anomaly'}' in target parameter from IP {event.source_ip}."
        }
    return None
```

#### 3. Rule 3: Privileged Access Abuse (`app/detection/rules/privilege_abuse.py`)
```python
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

ADMIN_RESOURCES = ["/api/v1/admin", "/admin", "/config", "/users/roles", "/audit/purge"]

def evaluate_privilege_abuse(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Detects unauthorized requests targeting privileged routes, or HTTP 403 policy rejections.
    """
    is_admin_route = any(event.resource.startswith(r) for r in ADMIN_RESOURCES)
    is_unauthorized_type = event.event_type in ("unauthorized_access_attempt", "policy_deviation")

    if is_admin_route and (is_unauthorized_type or event.severity in ("high", "critical")):
        actor = event.username or "unauthenticated_actor"
        return {
            "rule_name": "PRIVILEGED_ACCESS_ABUSE",
            "severity": "critical",
            "confidence_score": 0.85,
            "description": f"Unauthorized principal '{actor}' attempted forbidden administrative access to '{event.resource}' from IP {event.source_ip}."
        }
    return None
```

#### 4. Rule 4: Transaction Anomaly Detector (`app/detection/rules/transaction_anomaly.py`)
```python
from datetime import timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

HIGH_VALUE_THRESHOLD = 10000.00
BURST_WINDOW_SECONDS = 60
BURST_COUNT_THRESHOLD = 4

def evaluate_transaction_anomaly(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    """
    Identifies high-value transfers or rapid transactional bursts indicative of fraud.
    """
    if event.event_type != "funds_transferred" or not event.metadata_json:
        return None

    amount = float(event.metadata_json.get("amount", 0.0))

    # Single High-Value Check
    if amount >= HIGH_VALUE_THRESHOLD:
        return {
            "rule_name": "TRANSACTION_ANOMALY_HIGH_VALUE",
            "severity": "medium",
            "confidence_score": 0.80,
            "description": f"High-value transfer of ${amount:,.2f} executed on account {event.metadata_json.get('source_account', 'N/A')} exceeding ${HIGH_VALUE_THRESHOLD:,.2f} baseline."
        }

    # Velocity Burst Check
    cutoff = event.timestamp - timedelta(seconds=BURST_WINDOW_SECONDS)
    recent_count = db.query(func.count(SecurityEvent.id)).filter(
        SecurityEvent.event_type == "funds_transferred",
        SecurityEvent.username == event.username,
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp <= event.timestamp
    ).scalar()

    if recent_count >= BURST_COUNT_THRESHOLD:
        return {
            "rule_name": "TRANSACTION_VELOCITY_BURST",
            "severity": "high",
            "confidence_score": 0.88,
            "description": f"Rapid transaction velocity detected: {recent_count} transfers within {BURST_WINDOW_SECONDS}s by user '{event.username}'."
        }
    return None
```

---

### Step 5.2: Detection Engine Dispatcher (`app/detection/engine.py`)

Create `backend/app/detection/engine.py`:
```python
from sqlalchemy.orm import Session
from typing import List

from app.models.telemetry import SecurityEvent
from app.models.detection import Detection
from app.detection.rules.brute_force import evaluate_brute_force
from app.detection.rules.sql_injection import evaluate_sql_injection
from app.detection.rules.privilege_abuse import evaluate_privilege_abuse
from app.detection.rules.transaction_anomaly import evaluate_transaction_anomaly
# Hand-off to risk scoring service in Phase 6 will be imported here

RULE_EVALUATORS = [
    evaluate_brute_force,
    evaluate_sql_injection,
    evaluate_privilege_abuse,
    evaluate_transaction_anomaly,
]

def process_security_event(event_id: int, db: Session) -> List[Detection]:
    """
    Runs all registered detection heuristics against a freshly ingested event.
    Creates detection alerts for any matching rules and invokes risk scoring.
    """
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        return []

    created_detections = []

    for evaluator in RULE_EVALUATORS:
        result = evaluator(event, db)
        if result:
            detection = Detection(
                event_id=event.id,
                rule_name=result["rule_name"],
                description=result["description"],
                severity=result["severity"],
                confidence_score=result["confidence_score"],
                is_resolved=False
            )
            db.add(detection)
            db.commit()
            db.refresh(detection)
            created_detections.append(detection)

            # In Phase 06: process_detection_risk(detection.id, db) will be called here

    return created_detections
```

---

### Step 5.3: Detections API Router (`app/api/v1/detections.py`)

Create `backend/app/api/v1/detections.py`:
```python
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.detection import Detection

router = APIRouter(prefix="/detections", tags=["Detections & Alerts"])

@router.get("", status_code=status.HTTP_200_OK)
def list_detections(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
    rule_name: Optional[str] = None,
    is_resolved: Optional[bool] = None,
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Retrieve security detections filtered by status, rule, or severity."""
    query = db.query(Detection)
    if severity:
        query = query.filter(Detection.severity == severity.lower())
    if rule_name:
        query = query.filter(Detection.rule_name == rule_name)
    if is_resolved is not None:
        query = query.filter(Detection.is_resolved == is_resolved)

    detections = query.order_by(Detection.created_at.desc()).offset(skip).limit(limit).all()
    return detections

@router.patch("/{detection_id}/resolve", status_code=status.HTTP_200_OK)
def resolve_detection(
    detection_id: int,
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Acknowledge and mark a detection alert as resolved."""
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if not detection:
        raise HTTPException(status_code=404, detail="Detection not found")

    detection.is_resolved = True
    db.commit()
    return {"status": "success", "message": f"Detection #{detection_id} marked as resolved"}
```

---

## ✅ Phase 5 Verification Checklist

- [ ] Connect `process_security_event` into `POST /api/v1/events` pipeline.
- [ ] **Test Brute Force Rule**:
  Post 5 consecutive `login_failed` events for `demo_user`. Confirm that `BRUTE_FORCE_SUSPECTED` is saved in `detections` table with `confidence_score: 0.95`.
- [ ] **Test SQL Injection Rule**:
  Post an event with `resource: "/api/v1/accounts?id=' OR '1'='1"`. Confirm `SQL_INJECTION_INDICATOR` fires.
- [ ] **Test Privileged Abuse Rule**:
  Post an event targeting `/api/v1/admin/roles` with `event_type: "unauthorized_access_attempt"`. Confirm `PRIVILEGED_ACCESS_ABUSE` fires with `severity: critical`.
- [ ] **Test Transaction Anomaly Rule**:
  Post a `funds_transferred` event with `metadata: {"amount": 25000.00}`. Confirm `TRANSACTION_ANOMALY_HIGH_VALUE` fires.
- [ ] Query `GET /api/v1/detections` — verifies all fired detections are returned with correct fields and descriptions.

