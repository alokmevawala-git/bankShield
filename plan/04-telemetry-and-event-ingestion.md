# Phase 04: Security Telemetry & Event Ingestion Pipeline

> **Milestone**: Establish the normalized JSON security event model, high-throughput ingestion endpoint (`/api/v1/events`), query filters, and telemetry statistics aggregator.  
> **Estimated Duration**: 2 hours  
> **Prerequisites**: Phase 02 and 03 completed, database operational.

---

## 🎯 Objectives & Deliverables

1. **Normalized Event Schema (`app/schemas/telemetry.py`)**: Strict Pydantic validation for the standardized security event model.
2. **Ingestion Endpoint (`POST /api/v1/events`)**: Validate, normalize, and commit raw incoming security events into PostgreSQL.
3. **Telemetry Query & Filtering (`GET /api/v1/events`)**: High-performance paginated queries supporting filtering by `source_ip`, `username`, `event_type`, `severity`, and time windows.
4. **Telemetry Stats Aggregation (`GET /api/v1/events/stats/summary`)**: Aggregated metrics (total event volume, counts by severity, top event types) to drive the SOC dashboard header and charts.
5. **Telemetry Generator Script (`scripts/generate_telemetry.py`)**: A CLI tool to stream realistic simulated banking events into the running system.

---

## 📡 Normalized Telemetry Schema Architecture

All components (web frontend, API middleware, simulated banking transactions, honeypots) emit telemetry using this unified schema:

```json
{
  "timestamp": "2026-10-08T14:32:00Z",
  "source": "web",
  "event_type": "login_failed",
  "username": "demo_user",
  "source_ip": "10.0.2.15",
  "resource": "/api/v1/auth/login",
  "severity": "medium",
  "metadata": {
    "attempt_count": 3,
    "user_agent": "Mozilla/5.0 ...",
    "failure_reason": "invalid_password"
  }
}
```

### Supported Event Types Matrix
* `login_failed`: Unsuccessful authentication attempt
* `login_success`: Successful authentication
* `sql_syntax_anomaly`: Input metacharacters detected in query/body
* `admin_action_executed`: Sensitive configuration or role modifications
* `funds_transferred`: Banking transaction execution
* `unauthorized_access_attempt`: HTTP 401/403 attempts from unprivileged actors
* `sensitive_data_export`: Bulk queries or account listings

---

## 📋 Step-by-Step Implementation

### Step 4.1: Pydantic Telemetry Schemas (`app/schemas/telemetry.py`)

Create `backend/app/schemas/telemetry.py`:
```python
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime

class SecurityEventCreate(BaseModel):
    timestamp: Optional[datetime] = Field(default_factory=datetime.utcnow)
    source: str = Field(..., example="web", description="Originating subsystem (web, api, auth_service, network)")
    event_type: str = Field(..., example="login_failed", description="Standard event type classification")
    username: Optional[str] = Field(None, example="demo_user", description="Associated username if known")
    source_ip: str = Field(..., example="192.168.1.105", description="Source IPv4 or IPv6 address")
    resource: str = Field(..., example="/api/v1/auth/login", description="URI or operational target")
    severity: str = Field(default="info", example="medium", description="info, low, medium, high, critical")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Arbitrary JSON contextual attributes")

class SecurityEventOut(BaseModel):
    id: int
    timestamp: datetime
    source: str
    event_type: str
    username: Optional[str]
    source_ip: str
    resource: str
    severity: str
    metadata: Optional[Dict[str, Any]] = Field(default=None, alias="metadata_json")

    class Config:
        from_attributes = True
        populate_by_name = True

class EventStatsSummary(BaseModel):
    total_events: int
    severity_breakdown: Dict[str, int]
    top_event_types: Dict[str, int]
    recent_activity_window_minutes: int
```

---

### Step 4.2: Ingestion & Query Router (`app/api/v1/events.py`)

Create `backend/app/api/v1/events.py`:
```python
from fastapi import APIRouter, Depends, Query, status, BackgroundTasks
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Optional
from datetime import datetime, timedelta, timezone

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.telemetry import SecurityEvent
from app.schemas.telemetry import SecurityEventCreate, SecurityEventOut, EventStatsSummary
# Detection Engine hook will be integrated in Phase 5

router = APIRouter(prefix="/events", tags=["Telemetry & Events"])

@router.post("", status_code=status.HTTP_201_CREATED)
def ingest_security_event(
    event_in: SecurityEventCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Ingests a normalized security event, persists to PostgreSQL, and dispatches
    to the Detection Engine asynchronously.
    """
    db_event = SecurityEvent(
        timestamp=event_in.timestamp or datetime.now(timezone.utc),
        source=event_in.source,
        event_type=event_in.event_type,
        username=event_in.username,
        source_ip=event_in.source_ip,
        resource=event_in.resource,
        severity=event_in.severity.lower(),
        metadata_json=event_in.metadata
    )
    db.add(db_event)
    db.commit()
    db.refresh(db_event)

    # In Phase 05, background_tasks.add_task(evaluate_event_rules, db_event.id) will trigger here

    return {
        "status": "ingested",
        "event_id": db_event.id,
        "timestamp": db_event.timestamp.isoformat()
    }

@router.get("", response_model=List[SecurityEventOut])
def list_security_events(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Filterable, paginated query endpoint for SOC telemetry investigation."""
    query = db.query(SecurityEvent)

    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.lower())
    if source_ip:
        query = query.filter(SecurityEvent.source_ip == source_ip)
    if username:
        query = query.filter(SecurityEvent.username == username)

    events = query.order_by(SecurityEvent.timestamp.desc()).offset(skip).limit(limit).all()
    return events

@router.get("/stats/summary", response_model=EventStatsSummary)
def get_event_stats(
    window_minutes: int = Query(60, ge=5, le=1440),
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Aggregates telemetry statistics over a rolling time window for the SOC Dashboard."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)

    total = db.query(SecurityEvent).filter(SecurityEvent.timestamp >= cutoff).count()

    # Severity distribution
    sev_rows = (
        db.query(SecurityEvent.severity, func.count(SecurityEvent.id))
        .filter(SecurityEvent.timestamp >= cutoff)
        .group_by(SecurityEvent.severity)
        .all()
    )
    sev_dict = {row[0]: row[1] for row in sev_rows}

    # Top event types
    type_rows = (
        db.query(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .filter(SecurityEvent.timestamp >= cutoff)
        .group_by(SecurityEvent.event_type)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(10)
        .all()
    )
    type_dict = {row[0]: row[1] for row in type_rows}

    return {
        "total_events": total,
        "severity_breakdown": sev_dict,
        "top_event_types": type_dict,
        "recent_activity_window_minutes": window_minutes
    }
```

---

### Step 4.3: Simulated Telemetry Generator Script (`scripts/generate_telemetry.py`)

Create `scripts/generate_telemetry.py` to stream realistic activity:
```python
import time
import random
import requests
from datetime import datetime, timezone

API_URL = "http://127.0.0.1:8000/api/v1/events"

EVENT_TEMPLATES = [
    {"source": "web", "event_type": "login_success", "username": "demo_user", "source_ip": "192.168.1.45", "resource": "/api/v1/auth/login", "severity": "info", "metadata": {"auth_method": "password"}},
    {"source": "web", "event_type": "login_failed", "username": "unknown_admin", "source_ip": "203.0.113.88", "resource": "/api/v1/auth/login", "severity": "medium", "metadata": {"failure_reason": "bad_password"}},
    {"source": "api", "event_type": "funds_transferred", "username": "demo_user", "source_ip": "192.168.1.45", "resource": "/api/v1/banking/transfer", "severity": "low", "metadata": {"amount": 75.00, "dest": "ACCT-4481"}},
    {"source": "auth_service", "event_type": "token_refresh", "username": "analyst", "source_ip": "10.0.2.15", "resource": "/api/v1/auth/refresh", "severity": "info", "metadata": {}},
]

def stream_events(count=20, delay=0.5):
    print(f"[*] Emitting {count} simulated security events to {API_URL}...")
    for i in range(count):
        payload = random.choice(EVENT_TEMPLATES).copy()
        payload["timestamp"] = datetime.now(timezone.utc).isoformat()
        try:
            r = requests.post(API_URL, json=payload, timeout=2.0)
            if r.status_code == 201:
                data = r.json()
                print(f"[+] Event #{i+1} Ingested: ID={data['event_id']} Type={payload['event_type']}")
            else:
                print(f"[-] Failed with status {r.status_code}: {r.text}")
        except Exception as e:
            print(f"[!] Request error: {e}")
        time.sleep(delay)

if __name__ == "__main__":
    stream_events()
```

---

## ✅ Phase 4 Verification Checklist

- [ ] Execute `POST /api/v1/events` with sample JSON payload:
  ```bash
  curl -s -X POST http://127.0.0.1:8000/api/v1/events \
    -H "Content-Type: application/json" \
    -d '{
      "source": "web",
      "event_type": "login_failed",
      "username": "demo_user",
      "source_ip": "192.168.1.15",
      "resource": "/api/v1/auth/login",
      "severity": "medium",
      "metadata": {"reason": "bad_pass"}
    }' | jq .
  ```
  Returns `{"status": "ingested", "event_id": 1, ...}` with HTTP 201.
- [ ] Run `python scripts/generate_telemetry.py` to stream 20 test events.
- [ ] Authenticate as `analyst` and query `GET /api/v1/events?limit=10`:
  Returns structured list of events with correct metadata parsing.
- [ ] Query `GET /api/v1/events/stats/summary`:
  Returns correct `total_events`, `severity_breakdown`, and `top_event_types`.

