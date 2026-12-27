"""Knowledge about banking for version 2 of the correlation rules (P8.7): who really uses an account, which addresses
spray the same customers, and where the money goes next. Design: improvement/CORRELATION_DESIGN.md."""
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.detection.rules.structuring import MIN_SENDERS
from app.models.correlation import DetectionEntity
from app.models.detection import Detection
from app.models.telemetry import SecurityEvent

HISTORY = timedelta(days=90)
SPRAY, FAN_IN = "PASSWORD_SPRAYING_SUSPECTED", "MULE_FAN_IN_SUSPECTED"
# Only guessing touches many users at once, so only there do several shared users mean one attack.
MERGE_RULES = (SPRAY, "BRUTE_FORCE_SUSPECTED", "DISTRIBUTED_LOGIN_GUESSING")


def is_usual_address(event: SecurityEvent, user: Optional[str], db: Session) -> bool:
    """Is this the address where we first saw the user logged in? Without any history nothing can be told apart: True."""
    from app.correlation.entities import UNPROVEN_USER_EVENTS, normalize_ip
    if not user or not event.source_ip:
        return True
    first = db.scalar(select(SecurityEvent.source_ip).where(
        func.lower(SecurityEvent.username) == user, SecurityEvent.event_type.not_in(UNPROVEN_USER_EVENTS),
        SecurityEvent.source_ip.is_not(None), SecurityEvent.timestamp >= event.timestamp - HISTORY,
        SecurityEvent.timestamp <= event.timestamp).order_by(SecurityEvent.timestamp, SecurityEvent.id).limit(1))
    return first is None or normalize_ip(first) == normalize_ip(event.source_ip)


def extra_links(detection: Detection, event: Optional[SecurityEvent], config, db: Session) -> Dict[int, str]:
    """{earlier detection: reason} for strong links that no shared entity shows."""
    if not event:
        return {}
    found = {}
    if config.spray_overlap and detection.rule_name == SPRAY:
        found |= {i: "victims" for i in _same_spray(event, config, db)}
    if config.follow_money and event.event_type == "funds_transferred":
        found |= {i: "money" for i in _money_came_from(event, config, db)}
    return found


def _same_spray(event, config, db) -> List[int]:
    """The latest alert of every other address that guessed the passwords of the same users."""
    from app.correlation.entities import normalize_ip
    since, e, s = event.timestamp - timedelta(hours=config.window_hours), DetectionEntity, SecurityEvent
    mine = normalize_ip(event.source_ip)
    latest = {value: i for value, i in db.execute(select(e.value, func.max(e.detection_id)).where(
        e.kind == "ip", e.rule_name == SPRAY, e.event_time >= since, e.event_time <= event.timestamp, e.value != mine).group_by(e.value))}
    if not latest:
        return []
    in_window = (s.event_type == "login_failed", s.timestamp >= since, s.timestamp <= event.timestamp)
    tried = select(func.lower(s.username)).where(s.source_ip == event.source_ip, *in_window)
    victims = defaultdict(set)
    for address, user in db.execute(select(s.source_ip, func.lower(s.username)).where(func.lower(s.username).in_(tried), *in_window).distinct()):
        victims[normalize_ip(address)].add(user)
    return [i for address, i in latest.items() if len(victims[address]) >= config.spray_overlap]


def _money_came_from(event, config, db) -> List[int]:
    """Earlier alerts about money that arrived in the account that now sends."""
    from app.correlation.entities import name
    account = name(event.metadata_json.get("source_account")) if isinstance(event.metadata_json, dict) else None
    if not account:
        return []
    e, s = DetectionEntity, SecurityEvent
    since = event.timestamp - timedelta(hours=config.window_hours)
    rows = db.execute(select(Detection.id, Detection.rule_name, s.metadata_json).join(e, e.detection_id == Detection.id).join(s, s.id == Detection.event_id).where(
        e.kind == "account", e.value == account, e.event_time >= since, e.event_time <= event.timestamp, s.id != event.id)
        .order_by(e.event_time.desc()).limit(200)).all()
    arrived = [(i, rule, name(m.get("source_account"))) for i, rule, m in rows if name(m.get("destination_account")) == account != name(m.get("source_account"))]
    # Many people pay a shop or an exchange. That connects nobody, unless the account was reported for collecting money.
    if len({sender for _, _, sender in arrived}) >= MIN_SENDERS and not any(rule == FAN_IN for _, rule, _ in arrived):
        return []
    return [i for i, _, _ in arrived]
