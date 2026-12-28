from datetime import timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional, Dict, Any
from app.detection.metadata import number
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

    amount = number(event.metadata_json, "amount")  # 0 when it is not a number

    # Single High-Value Check
    if amount >= HIGH_VALUE_THRESHOLD:
        return {
            "rule_name": "TRANSACTION_ANOMALY_HIGH_VALUE",
            "severity": "medium",
            "confidence_score": 0.80,
            "description": f"High-value transfer of ${amount:,.2f} executed on account {event.metadata_json.get('source_account', 'N/A')} exceeding ${HIGH_VALUE_THRESHOLD:,.2f} baseline."
        }

    # Velocity Burst Check. Without a name, transfers of different people would be counted as one person.
    if not event.username:
        return None

    cutoff = event.timestamp - timedelta(seconds=BURST_WINDOW_SECONDS)
    recent_count = db.query(func.count(SecurityEvent.id)).filter(
        SecurityEvent.event_type == "funds_transferred",
        SecurityEvent.username == event.username,
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp <= event.timestamp
    ).scalar()

    if recent_count and recent_count >= BURST_COUNT_THRESHOLD:
        return {
            "rule_name": "TRANSACTION_VELOCITY_BURST",
            "severity": "high",
            "confidence_score": 0.88,
            "description": f"Rapid transaction velocity detected: {recent_count} transfers within {BURST_WINDOW_SECONDS}s by user '{event.username}'."
        }
    return None

