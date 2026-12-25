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

