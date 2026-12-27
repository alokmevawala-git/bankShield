import logging
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional

from app.core.config import settings
from app.core.database import is_database_down
from app.models.correlation import IncidentMember
from app.models.incident import Incident, IncidentNote
from app.models.detection import Detection, RiskScore
from app.models.audit import AuditLog

log = logging.getLogger("bankshield.incidents")

INCIDENT_THRESHOLD_SCORE = 60.0
ACCUMULATED_RISK = "ACCUMULATED_RISK"  # weak signals that built up (app/risk); always worth a ticket

TRUE_POSITIVE, FALSE_POSITIVE = "TRUE_POSITIVE", "FALSE_POSITIVE"  # verdicts of analysts

ALLOWED_TRANSITIONS = {
    "NEW": ["TRIAGED", "CLOSED"],
    "TRIAGED": ["INVESTIGATING", "CLOSED"],
    "INVESTIGATING": ["CONTAINED", "CLOSED"],
    "CONTAINED": ["RESOLVED"],
    "RESOLVED": ["CLOSED"],
    "CLOSED": [],
    "MERGED": []  # set by the correlation engine; work continues in the incident it was merged into
}

MANAGER_ONLY_STATES = ["RESOLVED", "CLOSED"]

def generate_incident_number(db: Session) -> str:
    """Generates a sequential human-readable incident ID: INC-YYYYMM-XXXX."""
    prefix = datetime.now(timezone.utc).strftime("INC-%Y%m-")
    count = db.query(func.count(Incident.id)).scalar() or 0
    return f"{prefix}{count + 1:04d}"

def check_and_create_incident(detection: Detection, risk_score: RiskScore, db: Session) -> Optional[Incident]:
    """
    Puts the detection into an incident. It opens one if the composite score is >= 60 or the severity is CRITICAL;
    correlation adds it to an existing one if they are linked, whatever its score.
    """
    serious = risk_score.composite_score >= INCIDENT_THRESHOLD_SCORE or detection.severity.lower() == "critical" or detection.rule_name == ACCUMULATED_RISK
    if settings.CORRELATION_ENABLED:
        from app.correlation.engine import correlate
        detection_id = detection.id
        try:
            return correlate(detection, risk_score, serious, db)
        except Exception as error:
            db.rollback()
            if is_database_down(error):
                raise  # finished later (detection/engine.py), and then in the right incident
            # A fault in correlation must never hide an alert: fall back to one incident for this alert.
            log.exception("Correlation failed for detection %s", detection_id)
    if not serious:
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
        assigned_to=None,
        first_seen=detection.event.timestamp if detection.event else None,
        last_seen=detection.event.timestamp if detection.event else None
    )
    db.add(incident)
    db.flush()
    db.add(IncidentMember(detection_id=detection.id, incident_id=incident.id))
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

def set_verdict(incident: Incident, verdict: Optional[str], actor_username: str, actor_role: str, db: Session, address: str) -> Incident:
    """Was it a real attack? A new incident counts as taken on, so that correlation no longer merges it into another one."""
    db.refresh(incident, with_for_update=True)  # it could have been merged a moment ago
    if incident.status == "MERGED":
        raise ValueError("This incident was merged into another one. Judge that one.")
    if incident.verdict == verdict:
        return incident
    old = incident.verdict
    incident.verdict = verdict
    incident.verdict_at = datetime.now(timezone.utc) if verdict else None
    incident.verdict_by = actor_username if verdict else None
    record = AuditLog(actor_username=actor_username, action="INCIDENT_VERDICT", resource=f"/api/v1/incidents/{incident.id}", result="SUCCESS",
                      ip_address=address, details={"from": old, "to": verdict, "incident_number": incident.incident_number})
    if incident.status == "NEW":
        return transition_incident_status(incident, "TRIAGED", actor_username, actor_role, db, address, also=record)
    db.add(record)
    db.commit()
    return incident

def transition_incident_status(
    incident: Incident,
    new_status: str,
    actor_username: str,
    actor_role: str,
    db: Session,
    address: str = "127.0.0.1",
    also: Optional[AuditLog] = None
) -> Incident:
    """Validates state transitions and RBAC authorization. address: where the actor's request came from. also: saved with it."""
    target_status = new_status.upper()
    current_status = incident.status.upper()

    if target_status not in ALLOWED_TRANSITIONS.get(current_status, []):
        raise ValueError(f"Invalid transition from '{current_status}' to '{target_status}'. Allowed: {ALLOWED_TRANSITIONS.get(current_status)}")

    if target_status in MANAGER_ONLY_STATES and actor_role not in ("manager", "administrator"):
        raise PermissionError(f"Role '{actor_role}' is not authorized to transition incident to '{target_status}'. Requires 'manager' or 'administrator'.")

    incident.status = target_status
    # Audit record in the same transaction: no change without its record
    audit_entry = AuditLog(
        actor_username=actor_username,
        action="INCIDENT_STATUS_TRANSITION",
        resource=f"/api/v1/incidents/{incident.id}",
        result="SUCCESS",
        ip_address=address,
        details={"from": current_status, "to": target_status, "incident_number": incident.incident_number}
    )
    db.add(audit_entry)
    if also:
        db.flush()  # so that the two records keep this order
        db.add(also)
    db.commit()
    db.refresh(incident)

    return incident

