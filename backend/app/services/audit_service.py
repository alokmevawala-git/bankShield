from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from app.models.audit import AuditLog
from app.utils.sanitizer import sanitize_payload

def record_audit_event(
    db: Session,
    actor_username: str,
    action: str,
    resource: str,
    result: str,
    ip_address: str,
    details: Optional[Dict[str, Any]] = None
) -> AuditLog:
    """
    Safely records an immutable audit log entry.
    Result must be: 'SUCCESS', 'FAILURE', or 'DENIED'.
    """
    clean_details = sanitize_payload(details) if details else {}

    audit_entry = AuditLog(
        timestamp=datetime.now(timezone.utc),
        actor_username=actor_username or "anonymous",
        action=action.upper(),
        resource=resource,
        result=result.upper(),
        ip_address=ip_address or "unknown",
        details=clean_details
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    return audit_entry

