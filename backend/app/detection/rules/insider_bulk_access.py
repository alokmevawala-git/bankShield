"""Insider bulk access (P3.8): one account reads far more customer data than its work needs.

Two measures, because not every source reports how many records a read returned (the demo bank does not):
- records read or exported, added up over a day;
- distinct resources read within an hour.
"""
from datetime import timedelta
from typing import Any, Dict, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.detection.metadata import number
from app.models.telemetry import SecurityEvent

# Compared on development campaign C6 in lab/results/p3_thresholds.md. Both depend on how much the staff normally read.
RECORDS_WINDOW_HOURS = 24
MIN_RECORDS = 2000
RESOURCES_WINDOW_HOURS = 1
MIN_RESOURCES = 30   # 20 also flagged ordinary analyst work with no attack present
DATA_EVENTS = ("data_access", "data_export")


def evaluate_insider_bulk_access(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    if event.event_type not in DATA_EVENTS or not event.username:
        return None

    def by_user(hours, *columns):
        return db.query(*columns).filter(
            SecurityEvent.username == event.username, SecurityEvent.event_type.in_(DATA_EVENTS),
            SecurityEvent.timestamp >= event.timestamp - timedelta(hours=hours), SecurityEvent.timestamp <= event.timestamp)

    records = sum(number(m, "records") for m, in by_user(RECORDS_WINDOW_HOURS, SecurityEvent.metadata_json))
    resources = by_user(RESOURCES_WINDOW_HOURS, func.count(func.distinct(SecurityEvent.resource))).scalar()
    if records >= MIN_RECORDS:
        reason = f"{records:,.0f} records within {RECORDS_WINDOW_HOURS}h"
    elif resources >= MIN_RESOURCES:
        reason = f"{resources} different resources within {RESOURCES_WINDOW_HOURS}h"
    else:
        return None
    return {
        "rule_name": "INSIDER_BULK_ACCESS",
        "severity": "high",
        # 0.75 keeps the risk score under the auto-quarantine limit of 85: an analyst with a busy day must not be locked out.
        "confidence_score": 0.75,
        "description": f"User '{event.username}' read or exported {reason} (now from {event.source_ip})."
    }
