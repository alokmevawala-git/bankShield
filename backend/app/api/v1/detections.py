from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.detection import Detection
from app.models.user import User
from app.services.audit_service import record

router = APIRouter(prefix="/detections", tags=["Detections & Alerts"])


def _to_dict(detection: Detection) -> dict:
    """All stored columns plus the ATT&CK tag, which is derived from the rule."""
    row = {c.name: getattr(detection, c.name) for c in Detection.__table__.columns}
    return {**row, "tactic": detection.tactic, "technique": detection.technique}


@router.get("", status_code=status.HTTP_200_OK)
def list_detections(
    skip: int = Query(0, ge=0, le=1_000_000_000),
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
    rule_name: Optional[str] = None,
    is_resolved: Optional[bool] = None,
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Retrieve security detections filtered by status, rule, or severity."""
    query = db.query(Detection)
    if severity:
        query = query.filter(Detection.severity == severity.lower())
    if rule_name:
        query = query.filter(Detection.rule_name == rule_name)
    if is_resolved is not None:
        query = query.filter(Detection.is_resolved == is_resolved)

    detections = query.order_by(Detection.created_at.desc()).offset(skip).limit(limit).all()
    return [_to_dict(d) for d in detections]

@router.get("/{detection_id}", status_code=status.HTTP_200_OK)
def get_detection(
    detection_id: int,
    db: Session = Depends(get_db),
    _user = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Retrieve a single detection alert by ID."""
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if not detection:
        raise HTTPException(status_code=404, detail="Detection not found")
    return _to_dict(detection)

@router.patch("/{detection_id}/resolve", status_code=status.HTTP_200_OK)
def resolve_detection(
    detection_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(["analyst", "manager", "administrator"]))
):
    """Acknowledge and mark a detection alert as resolved."""
    detection = db.query(Detection).filter(Detection.id == detection_id).first()
    if not detection:
        raise HTTPException(status_code=404, detail="Detection not found")

    if not detection.is_resolved:
        detection.is_resolved = True
        record(db, request, user.username, "DETECTION_RESOLVED", "SUCCESS", rule_name=detection.rule_name, severity=detection.severity)
        db.commit()
    return {"status": "success", "message": f"Detection #{detection_id} marked as resolved"}

