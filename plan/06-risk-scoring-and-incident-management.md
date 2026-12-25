# Phase 06: Explainable Risk Scoring & Incident Lifecycle Engine

> **Milestone**: Implement the mathematically transparent 4-factor risk scoring model (0–100), automated incident escalation at threshold $\ge 60$, and the 6-state incident response lifecycle with RBAC gates.  
> **Estimated Duration**: 2–3 hours  
> **Prerequisites**: Phases 02–05 completed, detections generating in PostgreSQL.

---

## 🎯 Objectives & Deliverables

1. **Explainable Risk Scoring Engine (`app/services/risk_service.py`)**: Implement the decomposed 4-factor additive formula ($W_{sev} + W_{conf} + W_{asset} + W_{actor}$) normalized to 0–100.
2. **Decomposed Auditability**: Persist each individual weight factor into the `risk_scores` table so every score can be audited and explained.
3. **Automated Incident Escalation**: Automatically instantiate an incident ticket (`INC-YYYYMM-XXXX`) whenever an alert's score is $\ge 60$ or severity is `CRITICAL`.
4. **State Machine Lifecycle (`app/services/incident_service.py`)**: Enforce valid transitions across the 6 lifecycle states (`NEW` ➔ `TRIAGED` ➔ `INVESTIGATING` ➔ `CONTAINED` ➔ `RESOLVED` ➔ `CLOSED`).
5. **RBAC Transition Gating**: Allow analysts to progress incidents up to `CONTAINED`; mandate manager or administrator privilege to approve `RESOLVED` or `CLOSED`.
6. **Incident API Endpoints (`app/api/v1/incidents.py`)**: Triage listing, detailed drill-down, state transition, and analyst investigation notes.

---

## 🧮 Multi-Factor Risk Scoring Formula

Unlike black-box models, BankShield's risk scoring is 100% deterministic, explainable, and demonstrable in technical interviews:

$$\text{Composite Risk Score} = W_{\text{sev}} + W_{\text{conf}} + W_{\text{asset}} + W_{\text{actor}}$$

```
+-----------------------------------------------------------------------------------------+
| FACTOR 1: Base Severity Weight (W_sev, 0 - 40 points)                                   |
|   • info: 5 pts    • low: 10 pts    • medium: 20 pts    • high: 30 pts    • crit: 40 pts|
+-----------------------------------------------------------------------------------------+
| FACTOR 2: Detection Confidence (W_conf, 0 - 25 points)                                  |
|   • Formula: confidence_score (0.0 to 1.0) * 25.0 points                                |
+-----------------------------------------------------------------------------------------+
| FACTOR 3: Target Asset Criticality (W_asset, 0 - 20 points)                             |
|   • Public static endpoint: 5 pts        • Customer self-service account: 10 pts        |
|   • Core banking transfer API: 15 pts    • Auth service / Admin / Audit log DB: 20 pts   |
+-----------------------------------------------------------------------------------------+
| FACTOR 4: Actor Privilege Context (W_actor, 0 - 15 points)                              |
|   • Unauthenticated IP: 5 pts            • Customer account: 8 pts                      |
|   • SOC Analyst: 12 pts                  • Administrator / Root: 15 pts                 |
+-----------------------------------------------------------------------------------------+
| SCORE NORMALIZATION & CLASSIFICATION (0 - 100)                                          |
|   • 0  - 29: LOW Risk                    • 60 - 84:  HIGH Risk (Spawns Incident)       |
|   • 30 - 59: MEDIUM Risk                 • 85 - 100: CRITICAL Risk (Spawns Incident)   |
+-----------------------------------------------------------------------------------------+
```

---

## 🔄 Incident Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> NEW: Auto-spawned (Score >= 60)
    NEW --> TRIAGED: Analyst reviews & acknowledges
    TRIAGED --> INVESTIGATING: Active triage & evidence review
    INVESTIGATING --> CONTAINED: Threat blocked / account frozen
    CONTAINED --> RESOLVED: Manager approval required
    RESOLVED --> CLOSED: Post-incident review completed
    NEW --> CLOSED: False Positive (Manager approval)
```

---

## 📋 Step-by-Step Implementation

### Step 6.1: Risk Scoring Service (`app/services/risk_service.py`)

Create `backend/app/services/risk_service.py`:
```python
from sqlalchemy.orm import Session
from app.models.detection import Detection, RiskScore
from app.models.telemetry import SecurityEvent
from app.services.incident_service import check_and_create_incident

SEVERITY_WEIGHTS = {
    "info": 5.0,
    "low": 10.0,
    "medium": 20.0,
    "high": 30.0,
    "critical": 40.0
}

def determine_asset_criticality(resource: str) -> float:
    """Evaluates the target resource's operational criticality (0 - 20)."""
    res = resource.lower()
    if any(k in res for k in ["/admin", "/auth", "/audit", "/config"]):
        return 20.0
    if any(k in res for k in ["/banking", "/transfer", "/accounts"]):
        return 15.0
    if any(k in res for k in ["/users", "/profile"]):
        return 10.0
    return 5.0

def determine_actor_privilege(username: str, db: Session) -> float:
    """Evaluates actor privilege context (0 - 15)."""
    if not username:
        return 5.0  # Unknown external IP
    from app.models.user import User
    user = db.query(User).filter(User.username == username).first()
    if not user:
        return 5.0
    if user.role == "administrator":
        return 15.0
    if user.role in ("manager", "analyst"):
        return 12.0
    return 8.0  # standard customer

def calculate_and_store_risk(detection_id: int, db: Session) -> RiskScore:
    """
    Computes decomposed risk factors, saves RiskScore record, and triggers incident check.
    """
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if not detection:
        raise ValueError("Detection not found")

    event = db.query(SecurityEvent).filter(SecurityEvent.id == detection.event_id).first() if detection.event_id else None

    # 1. Base Severity Weight (0 - 40)
    w_sev = SEVERITY_WEIGHTS.get(detection.severity.lower(), 20.0)

    # 2. Confidence Factor (0 - 25)
    w_conf = round(float(detection.confidence_score) * 25.0, 2)

    # 3. Asset Criticality (0 - 20)
    w_asset = determine_asset_criticality(event.resource) if event else 10.0

    # 4. Actor Privilege (0 - 15)
    w_actor = determine_actor_privilege(event.username, db) if event else 5.0

    # Composite sum (clamped 0 - 100)
    composite = min(100.0, max(0.0, w_sev + w_conf + w_asset + w_actor))

    # Severity Label
    if composite >= 85.0:
        label = "CRITICAL"
    elif composite >= 60.0:
        label = "HIGH"
    elif composite >= 30.0:
        label = "MEDIUM"
    else:
        label = "LOW"

    risk_record = RiskScore(
        detection_id=detection.id,
        base_severity_weight=w_sev,
        confidence_factor=w_conf,
        asset_criticality=w_asset,
        actor_privilege=w_actor,
        composite_score=composite,
        severity_label=label
    )
    db.add(risk_record)
    db.commit()
    db.refresh(risk_record)

    # Check for automatic incident escalation
    check_and_create_incident(detection, risk_record, db)

    return risk_record
```

---

### Step 6.2: Incident Management Service (`app/services/incident_service.py`)

Create `backend/app/services/incident_service.py`:
```python
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional

from app.models.incident import Incident, IncidentNote
from app.models.detection import Detection, RiskScore
from app.models.audit import AuditLog

INCIDENT_THRESHOLD_SCORE = 60.0

ALLOWED_TRANSITIONS = {
    "NEW": ["TRIAGED", "CLOSED"],
    "TRIAGED": ["INVESTIGATING", "CLOSED"],
    "INVESTIGATING": ["CONTAINED", "CLOSED"],
    "CONTAINED": ["RESOLVED"],
    "RESOLVED": ["CLOSED"],
    "CLOSED": []
}

MANAGER_ONLY_STATES = ["RESOLVED", "CLOSED"]

def generate_incident_number(db: Session) -> str:
    """Generates a sequential human-readable incident ID: INC-YYYYMM-XXXX."""
    prefix = datetime.now(timezone.utc).strftime("INC-%Y%m-")
    count = db.query(func.count(Incident.id)).scalar() or 0
    return f"{prefix}{count + 1:04d}"

def check_and_create_incident(detection: Detection, risk_score: RiskScore, db: Session) -> Optional[Incident]:
    """
    Automatically creates an Incident ticket if composite score >= 60 or severity is CRITICAL.
    """
    if risk_score.composite_score < INCIDENT_THRESHOLD_SCORE and detection.severity.lower() != "critical":
        return None

    # Check if incident already spawned for this detection
    existing = db.query(Incident).filter(Incident.detection_id == detection.id).first()
    if existing:
        return existing

    inc_num = generate_incident_number(db)
    incident = Incident(
        detection_id=detection.id,
        incident_number=inc_num,
        title=f"{detection.rule_name}: {risk_score.severity_label} Threat Flagged",
        description=detection.description,
        status="NEW",
        severity=risk_score.severity_label,
        assigned_to=None
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    # Audit log the auto-incident creation
    audit_entry = AuditLog(
        actor_username="system:detection_engine",
        action="INCIDENT_AUTO_CREATED",
        resource=f"/api/v1/incidents/{incident.id}",
        result="SUCCESS",
        ip_address="127.0.0.1",
        details={"incident_number": inc_num, "risk_score": risk_score.composite_score}
    )
    db.add(audit_entry)
    db.commit()

    return incident

def transition_incident_status(
    incident: Incident,
    new_status: str,
    actor_username: str,
    actor_role: str,
    db: Session
) -> Incident:
    """Validates state transitions and RBAC authorization."""
    target_status = new_status.upper()
    current_status = incident.status.upper()

    if target_status not in ALLOWED_TRANSITIONS.get(current_status, []):
        raise ValueError(f"Invalid transition from '{current_status}' to '{target_status}'. Allowed: {ALLOWED_TRANSITIONS.get(current_status)}")

    if target_status in MANAGER_ONLY_STATES and actor_role not in ("manager", "administrator"):
        raise PermissionError(f"Role '{actor_role}' is not authorized to transition incident to '{target_status}'. Requires 'manager' or 'administrator'.")

    incident.status = target_status
    db.commit()
    db.refresh(incident)

    # Audit record for status transition
    audit_entry = AuditLog(
        actor_username=actor_username,
        action="INCIDENT_STATUS_TRANSITION",
        resource=f"/api/v1/incidents/{incident.id}",
        result="SUCCESS",
        ip_address="127.0.0.1",
        details={"from": current_status, "to": target_status, "incident_number": incident.incident_number}
    )
    db.add(audit_entry)
    db.commit()

    return incident
```

---

### Step 6.3: Incidents API Router (`app/api/v1/incidents.py`)

Create `backend/app/api/v1/incidents.py`:
```python
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.models.user import User
from app.models.incident import Incident, IncidentNote
from app.services.incident_service import transition_incident_status

router = APIRouter(prefix="/incidents", tags=["Incident Response"])

class StatusUpdateRequest(BaseModel):
    status: str

class NoteCreateRequest(BaseModel):
    note: str

@router.get("")
def list_incidents(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Lists incidents with optional status and severity filters."""
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status.upper())
    if severity:
        query = query.filter(Incident.severity == severity.upper())

    return query.order_by(Incident.created_at.desc()).offset(skip).limit(limit).all()

@router.get("/{incident_id}")
def get_incident_details(
    incident_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Returns incident inspector details: detection, risk score decomposition, and notes."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    notes = db.query(IncidentNote).filter(IncidentNote.incident_id == incident.id).order_by(IncidentNote.created_at.asc()).all()

    return {
        "incident": incident,
        "detection": incident.detection,
        "risk_score": incident.detection.risk_score if incident.detection else None,
        "notes": notes
    }

@router.patch("/{incident_id}/status")
def update_status(
    incident_id: int,
    payload: StatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Enforces state machine progression and RBAC approvals."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    try:
        updated = transition_incident_status(
            incident=incident,
            new_status=payload.status,
            actor_username=current_user.username,
            actor_role=current_user.role,
            db=db
        )
        return {"status": "success", "incident_id": updated.id, "current_status": updated.status}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))

@router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: NoteCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Adds an analyst investigation observation to the incident record."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    note = IncidentNote(
        incident_id=incident.id,
        author_id=current_user.id,
        note=payload.note
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return {"status": "created", "note_id": note.id}
```

---

## ✅ Phase 6 Verification Checklist

- [ ] Trigger a detection with high severity (e.g. 5 failed logins via Brute Force rule).
- [ ] Inspect PostgreSQL `risk_scores` table:
  Confirm `composite_score >= 65.0`, with decomposed weights: `base_severity_weight = 30`, `confidence_factor = 23.75`, `asset_criticality = 20`, `actor_privilege = 5`.
- [ ] Inspect PostgreSQL `incidents` table:
  Confirm an incident was automatically created with `incident_number: "INC-202610-0001"`, `status: "NEW"`.
- [ ] As `analyst`, transition incident `NEW` ➔ `TRIAGED` (HTTP 200).
- [ ] As `analyst`, attempt to transition `CONTAINED` ➔ `RESOLVED`:
  Expect HTTP 403 Forbidden with message requiring `manager` or `administrator`.
- [ ] As `manager`, approve `CONTAINED` ➔ `RESOLVED` (HTTP 200).
- [ ] Add an analyst note (`POST /api/v1/incidents/1/notes`) and verify it renders in `GET /api/v1/incidents/1`.

