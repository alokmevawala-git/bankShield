from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.core.deps import require_roles
from app.models.audit import AuditLog

router = APIRouter(prefix="/audit", tags=["Audit Trail"])

@router.get("", status_code=status.HTTP_200_OK)
def list_audit_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    actor: Optional[str] = None,
    action: Optional[str] = None,
    result: Optional[str] = None,
    db: Session = Depends(get_db),
    # Strictly restricted: Analysts cannot view full immutable audit logs
    _user = Depends(require_roles(["manager", "administrator"]))
):
    """
    Retrieves immutable chronological audit trail.
    Restricted exclusively to Managers and Administrators.
    """
    query = db.query(AuditLog)
    if actor:
        query = query.filter(AuditLog.actor_username == actor)
    if action:
        query = query.filter(AuditLog.action == action.upper())
    if result:
        query = query.filter(AuditLog.result == result.upper())

    logs = query.order_by(AuditLog.timestamp.desc()).offset(skip).limit(limit).all()
    return logs

