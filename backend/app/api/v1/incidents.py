from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session
from typing import List, Literal, Optional

from app.core.database import get_db
from app.core.deps import get_current_user, require_roles
from app.core.middleware import IPSFirewallCache
from app.models.user import User
from app.models.incident import Incident, IncidentNote
from app.services.audit_service import record
from app.services.chain_service import build_chain, survivor
from app.services.incident_service import set_verdict, transition_incident_status

router = APIRouter(prefix="/incidents", tags=["Incident Response"])

class StatusUpdateRequest(BaseModel):
    status: str

class VerdictRequest(BaseModel):
    verdict: Optional[Literal["TRUE_POSITIVE", "FALSE_POSITIVE"]]

class NoteCreateRequest(BaseModel):
    note: str

    @field_validator("note")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("the note is empty")
        return v

@router.get("")
def list_incidents(
    skip: int = Query(0, ge=0, le=1_000_000_000),
    limit: int = Query(50, ge=1, le=200),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    include_merged: bool = False,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Lists incidents with optional status and severity filters. Incidents merged into another one are left out."""
    query = db.query(Incident)
    if not include_merged and (status or "").upper() != "MERGED":
        query = query.filter(Incident.merged_into_id.is_(None))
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

    # Notes written on incidents that were merged into this one stay visible here.
    ids = [incident.id] + [i for i, in db.query(Incident.id).filter(Incident.merged_into_id == incident.id)]
    notes = db.query(IncidentNote).filter(IncidentNote.incident_id.in_(ids)).order_by(IncidentNote.created_at.asc()).all()

    names = dict(db.query(User.id, User.username).filter(User.id.in_({n.author_id for n in notes if n.author_id})))
    return {
        "incident": incident,
        "detection": incident.detection,
        "source_ip": incident.detection.event.source_ip if incident.detection and incident.detection.event else None,
        "risk_score": incident.detection.risk_score if incident.detection else None,
        # Only the name: a whole user would carry the password hash.
        "notes": [{"id": n.id, "incident_id": n.incident_id, "author_id": n.author_id, "author": names.get(n.author_id),
                   "note": n.note, "created_at": n.created_at} for n in notes]
    }

@router.get("/{incident_id}/chain")
def get_incident_chain(
    incident_id: int,
    limit: int = Query(200, ge=1, le=1000, description="Alerts to return. The main path is always complete."),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """The attack chain: stages in order, main path, alerts, links with their reasons and related incidents.
    For a merged incident this is the chain of the incident it was merged into."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return build_chain(survivor(incident, db), limit, db)

@router.patch("/{incident_id}/status")
def update_status(
    incident_id: int,
    payload: StatusUpdateRequest,
    request: Request,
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
            db=db,
            address=IPSFirewallCache.get_client_ip(request)
        )
        return {"status": "success", "incident_id": updated.id, "current_status": updated.status}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except PermissionError as e:
        record(db, request, current_user.username, "ACCESS_DENIED", "DENIED", method=request.method, role=current_user.role,
               wanted=payload.status.upper(), incident_number=incident.incident_number)
        db.commit()
        raise HTTPException(status_code=403, detail=str(e))

@router.post("/{incident_id}/verdict")
def give_verdict(
    incident_id: int,
    payload: VerdictRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Real attack or false alarm, or null to take the verdict back. The console shows precision over time from it."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    try:
        updated = set_verdict(incident, payload.verdict, current_user.username, current_user.role, db, IPSFirewallCache.get_client_ip(request))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"incident_id": updated.id, "verdict": updated.verdict, "current_status": updated.status}

@router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: NoteCreateRequest,
    request: Request,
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
    db.flush()
    record(db, request, current_user.username, "INCIDENT_NOTE_ADDED", "SUCCESS", note_id=note.id, incident_number=incident.incident_number)
    db.commit()
    db.refresh(note)
    return {"status": "created", "note_id": note.id}

