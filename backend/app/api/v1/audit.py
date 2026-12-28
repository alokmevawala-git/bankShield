from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.audit.digest import digest_file_of
from app.audit.monitor import monitor
from app.audit.verify import verify
from app.core.database import get_db
from app.core.deps import require_roles
from app.models.audit import AuditLog
from app.models.user import User
from app.services.audit_service import record
from app.utils.untrusted import visible

router = APIRouter(prefix="/audit", tags=["Audit Trail"])

@router.get("", status_code=status.HTTP_200_OK)
def list_audit_logs(
    request: Request,
    skip: int = Query(0, ge=0, le=1_000_000_000),
    limit: int = Query(50, ge=1, le=500),
    actor: Optional[str] = None,
    action: Optional[str] = None,
    result: Optional[str] = None,
    db: Session = Depends(get_db),
    # Strictly restricted: analysts cannot view the audit log
    user: User = Depends(require_roles(["manager", "administrator"]))
):
    """
    The audit trail, newest first. GET /audit/verify says whether it was changed.
    Restricted exclusively to Managers and Administrators. Each reading is recorded, first, so nobody reads it without a trace.
    """
    filters = {"actor": actor, "action": action, "result": result}
    record(db, request, user.username, "AUDIT_LOG_READ", "SUCCESS", skip=skip, limit=limit, **{k: visible(v, 100) for k, v in filters.items() if v})
    db.commit()

    query = db.query(AuditLog)
    if actor:
        query = query.filter(AuditLog.actor_username == actor)
    if action:
        query = query.filter(AuditLog.action == action.upper())
    if result:
        query = query.filter(AuditLog.result == result.upper())

    logs = query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).offset(skip).limit(limit).all()
    return logs


@router.get("/status")
def audit_log_status(_user: User = Depends(require_roles(["manager", "administrator"]))):
    """The result of the last check, without a new one. The console asks every minute, so this is not recorded; it shows no rows."""
    return monitor.state()


@router.get("/verify")
def verify_audit_log(request: Request, db: Session = Depends(get_db), user: User = Depends(require_roles(["manager", "administrator"]))):
    """Checks the whole log. status: intact, broken (break_row is the first wrong row) or unsigned (the chain fits together,
    but signatures are missing, so it proves less)."""
    digests = digest_file_of(db.connection())
    report = asdict(verify(db))
    monitor.note(report["status"], report["message"])
    del report["unsigned"]
    record(db, request, user.username, "AUDIT_LOG_CHECKED", "SUCCESS", status=report["status"], checked_rows=report["checked_rows"])
    db.commit()
    return {**report, "public_key": digests.public_key if digests else None, "checked_at": datetime.now(timezone.utc)}

