import logging
from sqlalchemy.orm import Session
from typing import List

from app.models.telemetry import SecurityEvent
from app.models.detection import Detection
from app.detection.rules.brute_force import evaluate_brute_force
from app.detection.rules.impossible_travel import evaluate_impossible_travel
from app.detection.rules.password_spraying import evaluate_password_spraying
from app.detection.rules.sql_injection import evaluate_sql_injection
from app.detection.rules.privilege_abuse import evaluate_privilege_abuse
from app.detection.rules.transaction_anomaly import evaluate_transaction_anomaly
from app.detection.rules.structuring import evaluate_structuring
from app.detection.rules.insider_bulk_access import evaluate_insider_bulk_access
from app.detection.rules.rule_command_injection import evaluate_command_injection
from app.detection.rules.rule_path_traversal import evaluate_path_traversal
from app.detection.rules.rule_network_recon import evaluate_network_recon

log = logging.getLogger("bankshield.detection")

RULE_EVALUATORS = [
    evaluate_brute_force,
    evaluate_password_spraying,
    evaluate_impossible_travel,
    evaluate_sql_injection,
    evaluate_privilege_abuse,
    evaluate_transaction_anomaly,
    evaluate_structuring,
    evaluate_insider_bulk_access,
    evaluate_command_injection,
    evaluate_path_traversal,
    evaluate_network_recon,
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

            # Invoke Risk Scoring Engine (Phase 06) if available
            try:
                from app.services.risk_service import calculate_and_store_risk
                calculate_and_store_risk(detection.id, db)
            except ImportError:
                pass

    # Entity risk (P5): adds up over time, and decides about tickets for weak signals and about quarantine.
    try:
        from app.risk.engine import assess
        ticket = assess(event, created_detections, db)
        if ticket:
            created_detections.append(ticket)
    except Exception:
        # The alerts and their incidents are already stored; a fault here must not lose the event.
        db.rollback()
        log.exception("Entity risk failed for event %s", event_id)

    return created_detections

