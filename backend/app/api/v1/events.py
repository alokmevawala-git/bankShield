from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from typing import List, Optional
from datetime import datetime, timedelta, timezone

from app.core.database import get_db, is_database_down
from app.core.deps import require_roles
from app.core.limits import limit_events
from app.models.telemetry import SecurityEvent
from app.schemas.telemetry import SecurityEventCreate, SecurityEventOut, EventStatsSummary

router = APIRouter(prefix="/events", tags=["Telemetry & Events"])

@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(limit_events)])
def ingest_security_event(
    event_in: SecurityEventCreate,
    db: Session = Depends(get_db)
):
    """
    Ingests a normalized security event from a sender with the service token, persists to PostgreSQL, and runs
    the detection engine on it before answering.

    201: stored. "analysis" is "done", or "incomplete" if some checks failed; those are repeated later, so do not send it again.
    503 or 429: not stored, because the database is down or you send too fast. Send it again later.
    413 or 422: refused, too large or not valid. Sending it again does not help.
    500: it is not known whether it was stored. Sending it again could count it twice.
    """
    db_event = SecurityEvent(
        timestamp=event_in.timestamp,
        source=event_in.source,
        event_type=event_in.event_type,
        username=event_in.username,
        source_ip=event_in.source_ip,
        resource=event_in.resource,
        severity=event_in.severity,
        metadata_json=event_in.metadata
    )
    db.add(db_event)
    db.flush()  # if the database is down, this is where it shows, and the answer is 503 (main.py)
    event_id, timestamp = db_event.id, db_event.timestamp
    try:
        db.commit()
    except Exception as error:
        if is_database_down(error):
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "The database went away; the event may or may not be stored")
        raise

    # Dispatch to Detection Engine
    from app.detection.engine import process_security_event
    detections = process_security_event(event_id, db)
    try:
        complete = db_event.analysis == "done"
    except SQLAlchemyError:  # the database went away after the event was stored
        db.rollback()
        complete = False

    return {
        "status": "ingested",
        "event_id": event_id,
        "timestamp": timestamp.isoformat(),
        "analysis": "done" if complete else "incomplete",
        "detections_triggered": len(detections)
    }

@router.get("", response_model=List[SecurityEventOut])
def list_security_events(
    skip: int = Query(0, ge=0, le=1_000_000_000),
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
