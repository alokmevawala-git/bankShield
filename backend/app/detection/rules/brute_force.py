from datetime import timedelta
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

    if count and count >= THRESHOLD_FAILED_ATTEMPTS:
        target = f"user '{event.username}'" if event.username else f"IP {event.source_ip}"
        return {
            "rule_name": "BRUTE_FORCE_SUSPECTED",
            "severity": "high",
            "confidence_score": 0.95,
            "description": f"{count} failed login attempts detected targeting {target} within {WINDOW_SECONDS}s from IP {event.source_ip}."
        }
    return None

