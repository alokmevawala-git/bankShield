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

