"""What an event says about each entity: alerts, and weak signals that are too common to be alerts.

A weak signal is normal now and then. Only many of them, or different ones together, mean something.
"""
from dataclasses import replace
from datetime import timedelta
from typing import Dict, List, NamedTuple, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import settings
from app.correlation.config import ACTIVE as CORRELATION
from app.correlation.entities import extract, is_shared_ip, name, normalize_ip
from app.detection.metadata import number
from app.detection.rules.structuring import MIN_FAN_IN_AMOUNT, NEAR_LIMIT
from app.detection.rules.transaction_anomaly import HIGH_VALUE_THRESHOLD
from app.models.detection import Detection
from app.models.telemetry import SecurityEvent
from app.services.incident_service import ACCUMULATED_RISK

# Three levels, set before any result was seen.
LOW, MEDIUM, HIGH = 10.0, 20.0, 30.0
HISTORY = timedelta(days=90)
# Rules that say something about the person or the account, not about the address the request came from.
NOT_ABOUT_THE_ADDRESS = {"IMPOSSIBLE_TRAVEL", "INSIDER_BULK_ACCESS", "STRUCTURING_SUSPECTED", "MULE_FAN_IN_SUSPECTED",
                         "TRANSACTION_ANOMALY_HIGH_VALUE", "TRANSACTION_VELOCITY_BURST", "DISTRIBUTED_LOGIN_GUESSING"}


class Item(NamedTuple):
    rule: str
    tactic: Optional[str]
    points: float
    detection_id: Optional[int]


Entity = Tuple[str, str]


def alert_items(event: SecurityEvent, detections: List[Detection], db: Session) -> Dict[Entity, Item]:
    """The alert with the highest score for each entity. Two rules on one event are one piece of evidence."""
    found: Dict[Entity, Item] = {}
    rules = replace(CORRELATION, machines=settings.CORRELATION_MACHINES)  # with it on, routine alerts are weak evidence and add nothing
    for d in detections:
        if d.rule_name == ACCUMULATED_RISK or not d.risk_score:
            continue
        entities = {key for key, strong in extract(d, event, rules, db).items() if strong}
        has_user = any(kind == "user" for kind, _ in entities)
        for kind, value in entities:
            if kind in ("event", "session", "routine") or (kind == "ip" and d.rule_name in NOT_ABOUT_THE_ADDRESS):
                continue
            if d.rule_name == "MULE_FAN_IN_SUSPECTED" and value != name(event.metadata_json.get("destination_account")):
                continue  # the senders are victims or customers
            if kind == "account" and has_user and d.rule_name != "MULE_FAN_IN_SUSPECTED":
                continue  # the same person as the user
            item = Item(d.rule_name, d.tactic, d.risk_score.composite_score, d.id)
            if (kind, value) not in found or item.points > found[kind, value].points:
                found[kind, value] = item
    return found


def weak_items(event: SecurityEvent, db: Session) -> Dict[Entity, Item]:
    user = name(event.username)
    metadata = event.metadata_json if isinstance(event.metadata_json, dict) else {}
    found: Dict[Entity, Item] = {}

    def add(kind, value, rule, tactic, points):
        if value:
            found[kind, value] = Item(rule, tactic, points, None)

    if event.event_type == "login_failed":
        add("user", user, "LOGIN_FAILURE", "credential-access", LOW)
        add("ip", _address(event, db), "LOGIN_FAILURE", "credential-access", LOW)
    elif event.event_type == "login_success" and user and _is_new_address(event, db):
        add("user", user, "NEW_ADDRESS_LOGIN", "initial-access", MEDIUM)
    elif event.event_type == "unauthorized_access_attempt":
        add("user", user, "ACCESS_DENIED", "privilege-escalation", HIGH)
        add("ip", _address(event, db), "ACCESS_DENIED", "privilege-escalation", HIGH)
    elif event.event_type == "funds_transferred":
        amount = number(metadata, "amount")
        source, destination = name(metadata.get("source_account")), name(metadata.get("destination_account"))
        if amount >= HIGH_VALUE_THRESHOLD / 2:
            add(*(("user", user) if user else ("account", source)), "LARGE_TRANSFER", "impact", HIGH if amount >= NEAR_LIMIT else MEDIUM)
        if amount >= MIN_FAN_IN_AMOUNT and destination and destination != source and _is_new_sender(event, metadata, db):
            add("account", destination, "NEW_SENDER", "impact", LOW)
    return found


def _address(event, db) -> Optional[str]:
    """None for an address that many people use: its risk would be the sum of strangers."""
    ip = normalize_ip(event.source_ip)
    if not ip or ip in {normalize_ip(i) for i in settings.CORRELATION_IGNORED_IPS} or is_shared_ip(event, CORRELATION.shared_ip_users, db):
        return None
    return ip


def _earlier(event, db):
    return db.query(SecurityEvent.id).filter(SecurityEvent.event_type == event.event_type, SecurityEvent.id != event.id,
                                             SecurityEvent.timestamp >= event.timestamp - HISTORY, SecurityEvent.timestamp <= event.timestamp)


def _is_new_address(event, db) -> bool:
    """False for the first login we ever see: then there is nothing to compare with."""
    logins = _earlier(event, db).filter(SecurityEvent.username == event.username)
    return logins.first() is not None and logins.filter(SecurityEvent.source_ip == event.source_ip).first() is None


def _is_new_sender(event, metadata, db) -> bool:
    paid = _earlier(event, db).filter(SecurityEvent.metadata_json["destination_account"].as_string() == metadata["destination_account"])
    source = metadata.get("source_account")
    same = SecurityEvent.metadata_json["source_account"].as_string() == source if isinstance(source, str) else SecurityEvent.username == event.username
    return paid.filter(same).first() is None
