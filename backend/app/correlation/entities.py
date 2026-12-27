"""Who and what a detection is about: event, session, user, IP address and accounts."""
import ipaddress
from datetime import timedelta
from typing import Dict, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.correlation import banking
from app.detection.rules.brute_force import THRESHOLD_FAILED_ATTEMPTS, WINDOW_SECONDS
from app.models.correlation import DetectionEntity
from app.models.detection import Detection
from app.models.telemetry import SecurityEvent

# In these events the user name is only claimed: whoever sent the request typed it.
CLAIMED_USER_EVENTS = {"login_failed", "password_reset_requested", "password_reset_failed"}
# These do not show that the person was logged in either: a reset token was enough.
UNPROVEN_USER_EVENTS = CLAIMED_USER_EVENTS | {"password_changed"}
# What a rule is about. That entity is strong evidence even where it would normally be weak.
RULE_SUBJECT = {
    "PASSWORD_SPRAYING_SUSPECTED": "ip",
    "DISTRIBUTED_LOGIN_GUESSING": "user",
    "MULE_FAN_IN_SUSPECTED": "destination",
}
SHARED_IP_WINDOW = ROUTINE_WINDOW = timedelta(hours=24)


def normalize_ip(text) -> Optional[str]:
    """One spelling per address, or None if it is not an address ("unknown" must never link two alerts)."""
    try:
        address = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


def name(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    return value.strip().casefold()[:255] or None


def _is_targeted(event: SecurityEvent, db: Session) -> bool:
    """Many failures for this very user, not just one try among many users."""
    failures = db.query(func.count(SecurityEvent.id)).filter(
        SecurityEvent.event_type == "login_failed", SecurityEvent.username == event.username,
        SecurityEvent.timestamp >= event.timestamp - timedelta(seconds=WINDOW_SECONDS),
        SecurityEvent.timestamp <= event.timestamp).scalar()
    return failures >= THRESHOLD_FAILED_ATTEMPTS


def is_shared_ip(event: SecurityEvent, limit: int, db: Session, window: timedelta = SHARED_IP_WINDOW) -> bool:
    """Did many people log in from this address?"""
    return _users(event, db, window, SecurityEvent.event_type == "login_success") >= limit


def is_used_by_many(event: SecurityEvent, limit: int, db: Session, window: timedelta) -> bool:
    """Did many people use this address while logged in? Also counts those whose login was before the first event we have,
    or long ago. The senders name a user only after checking the session, except in the event types left out here."""
    return _users(event, db, window, SecurityEvent.event_type.not_in(UNPROVEN_USER_EVENTS)) >= limit


def _users(event, db, window, condition) -> int:
    return db.query(func.count(func.distinct(func.lower(SecurityEvent.username)))).filter(
        condition, SecurityEvent.source_ip == event.source_ip,
        SecurityEvent.timestamp >= event.timestamp - window,
        SecurityEvent.timestamp <= event.timestamp).scalar()


def is_routine(detection: Detection, event: SecurityEvent, machine: str, limit: int, db: Session) -> bool:
    """Does this rule fire on this machine all the time? Such an alert says little about an attack."""
    e = DetectionEntity
    before = db.query(func.count(e.id)).filter(e.kind == "host", e.value == machine, e.rule_name == detection.rule_name, e.detection_id != detection.id,
                                               e.event_time >= event.timestamp - ROUTINE_WINDOW, e.event_time <= event.timestamp).scalar()
    return before >= limit


def extract(detection: Detection, event: SecurityEvent, config, db: Session) -> Dict[Tuple[str, str], bool]:
    """{(kind, value): strong}. Strong means that sharing it points to the same attack."""
    found: Dict[Tuple[str, str], bool] = {}

    def add(kind, value, strong):
        if value and kind in config.kinds:
            found[kind, value] = found.get((kind, value), False) or strong or not config.use_strength

    subject = RULE_SUBJECT.get(detection.rule_name)
    metadata = event.metadata_json if isinstance(event.metadata_json, dict) else {}
    add("event", str(event.id), True)
    add("session", name(metadata.get("session_id")), True)
    victim = config.victims_apart and subject == "destination"  # the case is about the account that collects the money
    account, user = name(metadata.get("source_account")), name(event.username)
    machine = name(metadata.get("host")) if config.machines else None
    routine = bool(machine and config.routine_alerts) and is_routine(detection, event, machine, config.routine_alerts, db)
    user_is_strong = bool(user) and not victim and not routine and (event.event_type not in CLAIMED_USER_EVENTS or subject == "user" or _is_targeted(event, db))
    if config.split_owner:
        who = "usual address" if banking.is_usual_address(event, user, db) else "other address"
        for value, strong in ((user, user_is_strong), (account, not victim)):
            if value and strong:
                found["identity", f"{value[:230]} ({who})"] = True
    add("account", account, not victim and not config.split_owner)
    add("account", name(metadata.get("destination_account")), subject == "destination")
    add("user", user, user_is_strong and not config.split_owner)
    if machine:
        found["host", machine] = not routine
    if routine:  # so that they fill one incident of their own instead of one each
        found["routine", f"{machine[:120]} {detection.rule_name}"] = True
    ip = normalize_ip(event.source_ip)
    if ip and ip not in {normalize_ip(i) for i in settings.CORRELATION_IGNORED_IPS}:
        add("ip", ip, not victim and not routine and (subject == "ip" or not is_shared_ip(event, config.shared_ip_users, db)))
    return found
