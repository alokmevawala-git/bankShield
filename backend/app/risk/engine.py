"""Adds each event to the risk of its entities, then acts on the level: ticket, escalate or quarantine."""
import logging
from datetime import datetime, timedelta
from math import log, log2
from typing import List, Optional

from sqlalchemy import func, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.correlation.config import ACTIVE as CORRELATION
from app.correlation.engine import utc
from app.correlation.entities import is_used_by_many
from app.models.audit import AuditLog
from app.models.correlation import IncidentMember
from app.models.detection import Detection
from app.models.incident import Incident, IncidentNote
from app.models.risk import EntityRisk, RiskContribution
from app.models.telemetry import SecurityEvent
from app.risk import config as settings
from app.risk.model import LEVELS, State, add, breakdown, fade, level
from app.risk.signals import ACCUMULATED_RISK, alert_items, weak_items

logger = logging.getLogger("bankshield.risk")


def assess(event: SecurityEvent, detections: List[Detection], db: Session, config=None, resume: bool = False) -> Optional[Detection]:
    """Returns the ticket detection if weak signals pushed an entity over the limit.
    resume: an earlier run may have stopped after the points were counted and before anything was done about them."""
    config = config or settings.ACTIVE
    items = alert_items(event, detections, db) if detections else weak_items(event, db)
    if not items:
        return None
    if db.scalar(select(RiskContribution.id).where(RiskContribution.event_id == event.id).limit(1)):
        return _act(event, detections, _counted(event, config, db), config, db) if resume else None
    moment, changes = utc(event.timestamp), []
    for (kind, value), item in sorted(items.items()):  # always in the same order, so two events cannot block each other
        row = _locked_row(kind, value, db)
        state = state_of(row)
        incident = _incident_of(item.detection_id, db)
        own = {s["tactic"] for s in state.sources.values()} | {item.tactic}
        chain_tactics = len(set(incident.stages or {}) - own) if incident else 0
        fade(state, moment, config)
        before = level(breakdown(state, config)["score"], config)
        add(state, moment, item.rule, item.tactic, item.points, item.detection_id is not None, chain_tactics, config,
            repeats=kind != "host")  # one fault of a machine can raise the same alert all day
        result = breakdown(state, config)
        _save(row, state, result["score"], config)
        if incident:
            row.incident_id = incident.id
        db.add(RiskContribution(event_id=event.id, detection_id=item.detection_id, kind=kind, value=value, rule_name=item.rule, tactic=item.tactic,
                                points=item.points, chain_tactics=chain_tactics, score_after=result["score"], event_time=moment))
        changes.append((row, result, before))
    db.commit()
    return _act(event, detections, changes, config, db)


def _counted(event, config, db) -> list:
    """The changes that this event already made, as if every limit had just been passed. A row with an incident has its ticket."""
    changes, ticket = [], _ticket_of(event, db)
    incident = _incident_of(ticket.id, db) if ticket else None
    for c in db.scalars(select(RiskContribution).where(RiskContribution.event_id == event.id).order_by(RiskContribution.kind, RiskContribution.value)):
        row = db.scalars(select(EntityRisk).where(EntityRisk.kind == c.kind, EntityRisk.value == c.value)).one()
        changes.append((row, breakdown(state_of(row), config), "NONE" if row.incident_id is None else "TICKET"))
    if incident and any(row.incident_id == incident.id for row, _, _ in changes):  # one ticket per event, and it is complete
        changes = [(row, result, "TICKET") for row, result, _ in changes]
    return changes


def _ticket_of(event, db) -> Optional[Detection]:
    return db.scalars(select(Detection).where(Detection.event_id == event.id, Detection.rule_name == ACCUMULATED_RISK)).first()


def _act(event, detections, changes, config, db) -> Optional[Detection]:
    ticket = None
    risen = [(row, result) for row, result, before in changes if LEVELS.index(row.level) > LEVELS.index(before)]
    opening = [(row, result) for row, result, before in changes if before == "NONE" and row.level != "NONE"]
    if opening and not detections:
        # Alerts open incidents themselves; weak signals need a ticket. One per event is enough.
        ticket = _open_ticket(event, *max(opening, key=lambda r: r[1]["score"]), db)
    for row, result in risen:
        if row.level in ("ESCALATE", "QUARANTINE"):
            _escalate(row, result, db)
    for row, result, _ in changes:
        if row.kind == "ip" and detections and row.level == "QUARANTINE" and row.alert_events >= config.quarantine_alerts:
            if is_used_by_many(event, CORRELATION.shared_ip_users, db, timedelta(days=config.shared_ip_days)):
                logger.warning("Not blocking %s (risk %.0f): many people use it, so a person must decide", row.value, result["score"])
                _tell_analysts(row, db)
            else:
                _quarantine(row, result, max(d.id for d in detections), db)
    return ticket


def state_of(row: EntityRisk) -> State:
    return State(utc(row.as_of) if row.as_of else None, dict(row.sources), row.chain, row.alert_events)


def current(row: EntityRisk, now: datetime, config=None) -> dict:
    """The row as of now, with its score explained."""
    config = config or settings.ACTIVE
    state = state_of(row)
    fade(state, now, config)
    result = breakdown(state, config)
    return {"kind": row.kind, "value": row.value, **{k: round(v, 1) if isinstance(v, float) else v for k, v in result.items()},
            "level": level(result["score"], config), "last_event": utc(row.as_of), "alert_events": state.alert_events, "incident_id": row.incident_id,
            "sources": sorted(({"rule_name": r, "tactic": s["tactic"], "count": s["count"], "points": round(s["points"], 1)}
                               for r, s in state.sources.items()), key=lambda s: -s["points"])}


def _locked_row(kind, value, db) -> EntityRisk:
    insert = (postgresql if db.get_bind().dialect.name == "postgresql" else sqlite).insert(EntityRisk)
    db.execute(insert.values(kind=kind, value=value, sources={}, chain=0, alert_events=0, score=0, level="NONE", rank=0).on_conflict_do_nothing())
    return db.scalars(select(EntityRisk).where(EntityRisk.kind == kind, EntityRisk.value == value)
                      .with_for_update().execution_options(populate_existing=True)).one()


def _save(row, state, score, config):
    row.as_of, row.sources, row.chain, row.alert_events = state.as_of, state.sources, state.chain, state.alert_events
    row.score, row.level = score, level(score, config)
    row.rank = log2(max(score, 0.01)) + state.as_of.timestamp() / 3600 / config.half_life_hours


def refresh_ranks(db: Session, config=None) -> int:
    """Ranks depend on the half-life, so they are wrong after it was changed. Called at every start (PostgreSQL)."""
    config = config or settings.ACTIVE
    rank = func.ln(func.greatest(EntityRisk.score, 0.01)) / log(2) + func.extract("epoch", EntityRisk.as_of) / 3600 / config.half_life_hours
    changed = db.execute(update(EntityRisk).where(EntityRisk.as_of.is_not(None), func.abs(EntityRisk.rank - rank) > 0.001).values(rank=rank)
                         .execution_options(synchronize_session=False)).rowcount
    db.commit()
    return changed


def _incident_of(detection_id, db) -> Optional[Incident]:
    member = db.get(IncidentMember, detection_id) if detection_id else None
    return db.get(Incident, member.incident_id) if member else None


def _open_ticket(event, row, result, db) -> Detection:
    from app.services.risk_service import finish_alert
    reasons = ", ".join(f"{s['count']}x {rule}" for rule, s in sorted(row.sources.items(), key=lambda s: -s[1]["points"]))
    # An earlier run may have stored the ticket and then stopped.
    detection = _ticket_of(event, db) or Detection(
        event_id=event.id, rule_name=ACCUMULATED_RISK, severity="high", confidence_score=0.6, is_resolved=False,
        description=f"Risk of {row.kind} {row.value} built up to {result['score']:.0f} through repeated or combined signals: {reasons}.")
    db.add(detection)
    db.commit()
    db.refresh(detection)
    finish_alert(detection, db)
    incident = _incident_of(detection.id, db)
    row.incident_id = incident.id if incident else None
    db.commit()
    return detection


def _escalate(row, result, db):
    incident = db.get(Incident, row.incident_id) if row.incident_id else None
    if incident is None or incident.severity == "CRITICAL" or incident.status in ("RESOLVED", "CLOSED", "MERGED"):
        return
    incident.severity = "CRITICAL"
    db.add(AuditLog(actor_username="system:risk_engine", action="INCIDENT_ESCALATED", resource=f"/api/v1/incidents/{incident.id}", result="SUCCESS",
                    ip_address="127.0.0.1", details={"entity": f"{row.kind}:{row.value}", "risk_score": round(result["score"], 1)}))
    db.commit()


def _tell_analysts(row, db):
    """Once per incident. An attacker with several accounts can log in with each of them to be spared from the block."""
    text = (f"[SOAR] {row.value} was not blocked automatically: at least {CORRELATION.shared_ip_users} people used it while logged in. "
            "Check whether they are real customers, and block it by hand if not.")
    if row.incident_id and not db.scalar(select(IncidentNote.id).where(IncidentNote.incident_id == row.incident_id, IncidentNote.note == text).limit(1)):
        db.add(IncidentNote(incident_id=row.incident_id, note=text))
        db.commit()


def _quarantine(row, result, detection_id, db):
    from app.services.ips_service import IPSService, is_protected
    if is_protected(row.value):
        logger.warning("Not blocking protected address %s (risk %.0f)", row.value, result["score"])
        return
    IPSService.quarantine_ip(ip_address=row.value, source_detection_id=detection_id, incident_id=row.incident_id, db=db,
                             reason=f"Auto-quarantine: risk {result['score']:.0f} from {row.alert_events} alerting events")
