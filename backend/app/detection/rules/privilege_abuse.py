from typing import Optional, Dict, Any
from app.models.telemetry import SecurityEvent

ADMIN_RESOURCES = ["/api/v1/admin", "/admin", "/config", "/users/roles", "/audit/purge"]
# Staff with the right role read these all day, so only a refused request counts, never the severity alone.
ROLE_RESTRICTED_RESOURCES = ["/api/v1/audit"]

def evaluate_privilege_abuse(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Detects unauthorized requests targeting privileged routes, or HTTP 403 policy rejections.
    """
    resource = event.resource or ""
    is_admin_route = any(resource.startswith(r) for r in ADMIN_RESOURCES)
    is_restricted_route = any(resource.startswith(r) for r in ROLE_RESTRICTED_RESOURCES)
    is_unauthorized_type = event.event_type in ("unauthorized_access_attempt", "policy_deviation")

    if (is_admin_route and (is_unauthorized_type or event.severity in ("high", "critical"))) or (is_restricted_route and is_unauthorized_type):
        actor = event.username or "unauthenticated_actor"
        return {
            "rule_name": "PRIVILEGED_ACCESS_ABUSE",
            "severity": "critical",
            "confidence_score": 0.85,
            "description": f"Unauthorized principal '{actor}' attempted forbidden administrative access to '{event.resource}' from IP {event.source_ip}."
        }
    return None

