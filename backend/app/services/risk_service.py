from sqlalchemy.orm import Session
from app.models.correlation import DetectionEntity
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
    if not resource:
        return 10.0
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

def finish_alert(detection: Detection, db: Session) -> None:
    """Score and incident of an alert. Does only what is missing: an earlier run may have been cut short in between."""
    if not detection.risk_score:
        calculate_and_store_risk(detection.id, db)
    elif not db.query(DetectionEntity.id).filter(DetectionEntity.detection_id == detection.id).first():
        check_and_create_incident(detection, detection.risk_score, db)

def calculate_and_store_risk(detection_id: int, db: Session) -> RiskScore:
    """
    Computes decomposed risk factors, saves RiskScore record, and triggers incident check.
    """
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if not detection:
        raise ValueError("Detection not found")

    # If already calculated, return existing
    if detection.risk_score:
        return detection.risk_score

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

