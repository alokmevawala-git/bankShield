"""Password spraying and distributed guessing (P3.6).

Brute force hits one account many times. Spraying tries a few passwords on many accounts, so no single account sees
enough failures to trip a per-account limit. What gives it away is breadth: many accounts failing from one address, or
one account failing from many addresses.

Offices and mobile carriers put many real customers behind one address, and customers mistype. A user who also logged
in successfully from that address during the window is therefore not counted.
"""
from datetime import timedelta
from typing import Any, Dict, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.telemetry import SecurityEvent

# Compared on development campaign C3 in lab/results/spraying_thresholds.md.
WINDOW_HOURS = 24
MIN_USERS_PER_IP = 5
MIN_IPS_PER_USER = 5


def evaluate_password_spraying(event: SecurityEvent, db: Session) -> Optional[Dict[str, Any]]:
    """Fires on a failed login once enough distinct users (per IP) or distinct IPs (per user) have failed."""
    if event.event_type != "login_failed" or not event.username:
        return None

    user = func.lower(SecurityEvent.username)
    this_user = event.username.lower()
    in_window = (SecurityEvent.timestamp >= event.timestamp - timedelta(hours=WINDOW_HOURS),
                 SecurityEvent.timestamp <= event.timestamp)
    failed = (SecurityEvent.event_type == "login_failed", *in_window)
    succeeded = (SecurityEvent.event_type == "login_success", *in_window)
    from_ip, by_user = SecurityEvent.source_ip == event.source_ip, user == this_user

    # This user can log in from this address, so the failure is most likely a typo.
    if db.query(SecurityEvent.id).filter(*succeeded, from_ip, by_user).first():
        return None

    users = db.query(func.count(func.distinct(user))).filter(
        *failed, from_ip,
        user.not_in(select(user).where(*succeeded, from_ip, SecurityEvent.username.is_not(None)))).scalar()
    if users >= MIN_USERS_PER_IP:
        return {
            "rule_name": "PASSWORD_SPRAYING_SUSPECTED",
            "severity": "high",
            "confidence_score": 0.85,
            "description": f"Failed logins for {users} different users from IP {event.source_ip} within {WINDOW_HOURS}h, none of whom logged in from it."
        }

    ips = db.query(func.count(func.distinct(SecurityEvent.source_ip))).filter(
        *failed, by_user,
        SecurityEvent.source_ip.not_in(select(SecurityEvent.source_ip).where(*succeeded, by_user))).scalar()
    if ips >= MIN_IPS_PER_USER:
        return {
            "rule_name": "DISTRIBUTED_LOGIN_GUESSING",
            "severity": "high",
            "confidence_score": 0.80,
            "description": f"Failed logins for user '{event.username}' from {ips} different IPs within {WINDOW_HOURS}h, none of which logged in as that user."
        }
    return None
