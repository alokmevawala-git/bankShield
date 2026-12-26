from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from fastapi import Request

from app.core.middleware import IPSFirewallCache
from app.models.audit import AuditLog
from app.utils.sanitizer import sanitize_payload
from app.utils.untrusted import visible

def record(db: Session, request: Request, actor: str, action: str, result: str, /, **details: Any) -> None:
    """Adds an audit record for what this request does. The caller commits, so the action and its record are saved together."""
    db.add(AuditLog(actor_username=visible(actor, 50), action=action, resource=visible(request.url.path, 255), result=result,
                    ip_address=IPSFirewallCache.get_client_ip(request), details=details or None))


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
    Safely records an audit log entry.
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

