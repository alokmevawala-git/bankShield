"""Puts each new detection into an incident: links, grouping and merging. One transaction, committed at the end."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set

from sqlalchemy import and_, func, intersect, or_, select, text, update
from sqlalchemy.orm import Session

from app.core.config import settings as app_settings
from app.correlation import banking, config as settings
from app.correlation.entities import extract
from app.correlation.kill_chain import can_follow
from app.models.audit import AuditLog
from app.models.correlation import DetectionEntity, DetectionLink, IncidentMember
from app.models.detection import Detection, RiskScore
from app.models.incident import Incident

CLOSED = ("RESOLVED", "CLOSED", "MERGED")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
_LOCK_ID = 0x42414E4B  # any fixed number; only one correlation runs at a time per database


def utc(moment: datetime) -> datetime:
    """SQLite returns times without a zone. All stored times are UTC."""
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def correlate(detection: Detection, risk: RiskScore, opens_incident: bool, db: Session, config=None) -> Optional[Incident]:
    """Returns the incident of this detection, or None if it is not serious enough and linked to nothing."""
    config = config or settings.chosen(app_settings.CORRELATION_VERSION, app_settings.CORRELATION_MACHINES)
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _LOCK_ID})
    member = db.get(IncidentMember, detection.id)
    if member:
        return db.get(Incident, member.incident_id)

    event = detection.event
    now = utc(event.timestamp) if event else datetime.now(timezone.utc)
    entities = extract(detection, event, config, db) if event else {}
    db.add_all(DetectionEntity(detection_id=detection.id, kind=k, value=v, strong=strong, rule_name=detection.rule_name,
                               tactic=detection.tactic, event_time=now) for (k, v), strong in entities.items())
    db.flush()
    links = _link(detection, now, entities, config, db)

    strong = [l for l in links if l["strong"] and l["groups"]]
    incidents = _open_incidents({l["other"] for l in strong}, now, config, db)
    if not incidents and not opens_incident:
        db.commit()
        return None

    if incidents:
        # An incident that someone is working on survives, otherwise the oldest one.
        incidents.sort(key=lambda i: (not _in_progress(i), i.id))
        incident = incidents[0]
        _add_members(incident, [detection.id], db)
        _raise_severity(incident, risk.severity_label)
    else:
        incident = _open(detection, risk, db)
    _add_members(incident, _loose_ends([l["other"] for l in strong], config, db), db)
    for other in incidents[1:]:
        _merge(incident, other, config, db)
    if config.use_strength and not _from_a_machine(entities):  # many machines share weak evidence every day, so there it does not add up
        for other in _open_incidents({l["other"] for l in links if not l["strong"] and l["groups"]}, now, config, db):
            if other.id != incident.id and _shared_weak_entities(incident, other, config, db) >= config.weak_merge_entities:
                survivor, absorbed = sorted((incident, other), key=lambda i: (not _in_progress(i), i.id))
                if _merge(survivor, absorbed, config, db):
                    incident = survivor
    _set_title(incident, db)
    db.commit()
    db.refresh(incident)
    return incident


# ---------------------------------------------------------------- links
def _from_a_machine(entities) -> bool:
    return any(kind == "host" for kind, _ in entities)  # only with config.machines


def _link(detection, now, entities, config, db) -> List[dict]:
    """Link to the nearest alert before and after this one, for each shared entity, tactic and strength.

    One link per group is enough: the other alerts of the group are already linked to each other. This keeps the
    graph small when one attacker raises thousands of alerts.
    """
    if not entities:
        return []
    window = timedelta(hours=config.machine_window_hours if _from_a_machine(entities) else config.window_hours)
    e = DetectionEntity
    same = or_(*(and_(e.kind == k, e.value == v) for k, v in entities))
    group = (e.kind, e.value, e.tactic, e.strong)
    found: Dict[int, dict] = {}
    for earlier in (True, False):
        when = and_(e.event_time <= now, e.event_time >= now - window) if earlier else and_(e.event_time > now, e.event_time <= now + window)
        order = (e.event_time.desc(), e.detection_id.desc()) if earlier else (e.event_time.asc(), e.detection_id.asc())
        ranked = select(e.detection_id, e.kind, e.value, e.strong, e.tactic, e.event_time,
                        func.row_number().over(partition_by=group, order_by=order).label("n")
                        ).where(same, when, e.detection_id != detection.id).subquery()
        for row in db.execute(select(ranked).where(ranked.c.n == 1)):
            link = found.setdefault(row.detection_id, {"other": row.detection_id, "earlier": earlier, "tactic": row.tactic,
                                                       "gap": abs((now - utc(row.event_time)).total_seconds()), "kinds": set(), "strong": False})
            link["kinds"].add(row.kind)
            link["strong"] |= row.strong and entities[row.kind, row.value]
    extra = banking.extra_links(detection, detection.event, config, db)
    for other, tactic, moment in db.execute(select(e.detection_id, e.tactic, e.event_time).where(e.kind == "event", e.detection_id.in_(extra))) if extra else ():
        link = found.setdefault(other, {"other": other, "earlier": True, "tactic": tactic, "gap": abs((now - utc(moment)).total_seconds()), "kinds": set()})
        link["kinds"].add(extra[other])
        link["strong"] = True
    for link in found.values():
        first, second = (link["tactic"], detection.tactic) if link["earlier"] else (detection.tactic, link["tactic"])
        # Alerts raised by one event belong together whatever their tactics are.
        link["plausible"] = "event" in link["kinds"] or can_follow(first, second)
        link["groups"] = link["plausible"] or not config.use_tactic_order
        a, b = (link["other"], detection.id) if link["earlier"] else (detection.id, link["other"])
        db.add(DetectionLink(from_id=a, to_id=b, shared=",".join(sorted(link["kinds"])), strong=link["strong"],
                             plausible=link["plausible"], gap_seconds=link["gap"]))
    db.flush()
    return list(found.values())


def _loose_ends(start: List[int], config, db) -> List[int]:
    """Earlier alerts without an incident that are connected to `start` by strong links that group alerts."""
    result: Set[int] = set()
    todo = set(start)
    while todo:
        taken = set(db.scalars(select(IncidentMember.detection_id).where(IncidentMember.detection_id.in_(todo))))
        fresh = todo - taken - result
        result |= fresh
        if not fresh:
            break
        rows = db.execute(select(DetectionLink.from_id, DetectionLink.to_id).where(
            DetectionLink.strong, *([DetectionLink.plausible] if config.use_tactic_order else []),
            or_(DetectionLink.from_id.in_(fresh), DetectionLink.to_id.in_(fresh)))).all()
        todo = {x for pair in rows for x in pair} - result
    return sorted(result)


# ---------------------------------------------------------------- incidents
def _in_progress(incident: Incident) -> bool:
    return incident.status != "NEW" or incident.assigned_to is not None


def _span_ok(first, last, config) -> bool:
    return last - first <= timedelta(days=config.max_span_days)


def _open_incidents(detection_ids, now, config, db) -> List[Incident]:
    if not detection_ids:
        return []
    ids = select(IncidentMember.incident_id).where(IncidentMember.detection_id.in_(detection_ids))
    rows = db.scalars(select(Incident).where(Incident.id.in_(ids), Incident.status.not_in(CLOSED))).all()
    return [i for i in rows if _span_ok(min(now, utc(i.first_seen or now)), max(now, utc(i.last_seen or now)), config)]


def _open(detection, risk, db) -> Incident:
    from app.services.incident_service import generate_incident_number
    incident = Incident(detection_id=detection.id, incident_number=generate_incident_number(db),
                        title=f"{detection.rule_name}: {risk.severity_label} Threat Flagged", description=detection.description,
                        status="NEW", severity=risk.severity_label, assigned_to=None, detection_count=0, stages={})
    db.add(incident)
    db.flush()
    _add_members(incident, [detection.id], db)
    _audit("INCIDENT_AUTO_CREATED", incident, {"incident_number": incident.incident_number, "risk_score": risk.composite_score}, db)
    return incident


def _audit(action, incident, details, db):
    db.add(AuditLog(actor_username="system:detection_engine", action=action, resource=f"/api/v1/incidents/{incident.id}",
                    result="SUCCESS", ip_address="127.0.0.1", details=details))


def _raise_severity(incident, label):
    if label in SEVERITIES and SEVERITIES.index(label) > SEVERITIES.index(incident.severity if incident.severity in SEVERITIES else "LOW"):
        incident.severity = label


def _add_members(incident, detection_ids, db):
    if not detection_ids:
        return
    db.add_all(IncidentMember(detection_id=d, incident_id=incident.id) for d in detection_ids)
    # Every detection with an event has exactly one "event" entity, which carries its tactic and time.
    rows = db.execute(select(DetectionEntity.tactic, DetectionEntity.event_time).where(
        DetectionEntity.kind == "event", DetectionEntity.detection_id.in_(detection_ids))).all()
    stages = {}
    for tactic, moment in rows:
        moment = utc(moment)
        _widen(incident, moment, moment)
        if tactic:
            _join_stage(stages, tactic, {"first": moment.isoformat(), "last": moment.isoformat(), "count": 1})
    _join_stages(incident, stages)
    incident.detection_count = (incident.detection_count or 0) + len(detection_ids)
    db.flush()


def _widen(incident, first, last):
    incident.first_seen = min(first, utc(incident.first_seen)) if incident.first_seen else first
    incident.last_seen = max(last, utc(incident.last_seen)) if incident.last_seen else last


def _join_stage(stages, tactic, new):
    old = stages.get(tactic)
    stages[tactic] = {"first": min(old["first"], new["first"]), "last": max(old["last"], new["last"]),
                      "count": old["count"] + new["count"]} if old else dict(new)


def _join_stages(incident, new):
    stages = dict(incident.stages or {})  # a new object, so that the change is noticed and saved
    for tactic, stage in new.items():
        _join_stage(stages, tactic, stage)
    incident.stages = stages


def ordered_tactics(incident) -> List[str]:
    return sorted(incident.stages or {}, key=lambda t: datetime.fromisoformat(incident.stages[t]["first"]))


def _set_title(incident, db):
    tactics = ordered_tactics(incident)
    if len(tactics) > 1:
        incident.title = ("Attack chain: " + " > ".join(t.replace("-", " ") for t in tactics))[:200]


def _merge(target: Incident, other: Incident, config, db) -> bool:
    """Move everything from `other` into `target`. Refused if people work on both, or if the result spans too long."""
    if _in_progress(target) and _in_progress(other):
        return False
    first, last = min(utc(target.first_seen), utc(other.first_seen)), max(utc(target.last_seen), utc(other.last_seen))
    if not _span_ok(first, last, config):
        return False
    db.execute(update(IncidentMember).where(IncidentMember.incident_id == other.id).values(incident_id=target.id))
    db.execute(update(Incident).where(Incident.merged_into_id == other.id).values(merged_into_id=target.id))
    _widen(target, first, last)
    _join_stages(target, other.stages or {})
    target.detection_count += other.detection_count
    _raise_severity(target, other.severity)
    other.status, other.merged_into_id = "MERGED", target.id
    _audit("INCIDENT_MERGED", other, {"incident_number": other.incident_number, "merged_into": target.incident_number}, db)
    db.flush()
    return True


def _shared_weak_entities(a: Incident, b: Incident, config, db) -> int:
    """Different entities that both incidents share in alerts of the same rule."""
    e, m = DetectionEntity, IncidentMember
    # Two payments to the same shop by the same customer share a user and an account too, but are no attack in common.
    only = [e.rule_name.in_(banking.MERGE_RULES)] if config.victims_apart else []

    def of(incident):
        return select(e.kind, e.value, e.rule_name).join(m, m.detection_id == e.detection_id).where(m.incident_id == incident.id, *only)

    # Each side is read once. Joining alert with alert took minutes when one shared address raised thousands of them (G70).
    both = intersect(of(a), of(b)).subquery()
    return db.scalar(select(func.count()).select_from(select(both.c.kind, both.c.value).distinct().subquery()))
