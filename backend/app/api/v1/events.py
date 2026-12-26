from fastapi import APIRouter, Depends, Query, status, BackgroundTasks
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Optional
from datetime import datetime, timedelta, timezone

from app.core.database import get_db
from app.core.deps import require_ingest_token, require_roles
from app.models.telemetry import SecurityEvent
from app.schemas.telemetry import SecurityEventCreate, SecurityEventOut, EventStatsSummary

router = APIRouter(prefix="/events", tags=["Telemetry & Events"])

@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_ingest_token)])
def ingest_security_event(
    event_in: SecurityEventCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Ingests a normalized security event from a sender with the service token, persists to PostgreSQL, and dispatches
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

    # Dispatch to Detection Engine
    from app.detection.engine import process_security_event
    detections = process_security_event(db_event.id, db)

    return {
        "status": "ingested",
        "event_id": db_event.id,
        "timestamp": db_event.timestamp.isoformat(),
        "detections_triggered": len(detections)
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
