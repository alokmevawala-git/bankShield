"""The attack chain of an incident, for the API (P4.5)."""
from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from app.correlation.engine import ordered_tactics, utc
from app.correlation.kill_chain import main_path
from app.models.correlation import DetectionEntity, DetectionLink, IncidentMember
from app.models.detection import Detection
from app.models.incident import Incident
from app.models.telemetry import SecurityEvent


def survivor(incident: Incident, db: Session) -> Incident:
    return db.get(Incident, incident.merged_into_id) if incident.merged_into_id else incident


def build_chain(incident: Incident, limit: int, db: Session) -> dict:
    """Stages and the main path cover the whole incident. `alerts` and `links` are cut at `limit` alerts, but always
    include the main path."""
    rows = db.execute(
        select(Detection, SecurityEvent).join(IncidentMember, IncidentMember.detection_id == Detection.id)
        .outerjoin(SecurityEvent, SecurityEvent.id == Detection.event_id).where(IncidentMember.incident_id == incident.id)).all()
    alerts = [{"id": d.id, "time": utc(e.timestamp if e else d.created_at), "rule_name": d.rule_name, "tactic": d.tactic,
               "technique": d.technique, "severity": d.severity, "description": d.description,
               "username": e.username if e else None, "source_ip": e.source_ip if e else None} for d, e in rows]
    alerts.sort(key=lambda a: (a["time"], a["id"]))

    m_from, m_to = aliased(IncidentMember), aliased(IncidentMember)
    links = db.scalars(select(DetectionLink).join(m_from, m_from.detection_id == DetectionLink.from_id)
                       .join(m_to, m_to.detection_id == DetectionLink.to_id)
                       .where(m_from.incident_id == incident.id, m_to.incident_id == incident.id)).all()
    path = main_path([(a["id"], a["tactic"]) for a in alerts], [(l.from_id, l.to_id, l.gap_seconds) for l in links if l.plausible])

    shown = set(path) | {a["id"] for a in alerts[:limit]}
    entities = db.execute(select(DetectionEntity.kind, DetectionEntity.value).join(
        IncidentMember, IncidentMember.detection_id == DetectionEntity.detection_id).where(
        IncidentMember.incident_id == incident.id, DetectionEntity.kind != "event").distinct()).all()
    stages = incident.stages or {}
    return {
        "incident_id": incident.id,
        "incident_number": incident.incident_number,
        "status": incident.status,
        "is_chain": len(stages) > 1,
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "alert_count": len(alerts),
        "stages": [{"tactic": t, **stages[t]} for t in ordered_tactics(incident)],
        "main_path": path,
        "alerts": [a for a in alerts if a["id"] in shown],
        "links": [{"from": l.from_id, "to": l.to_id, "shared": l.shared.split(","), "strong": l.strong, "plausible": l.plausible,
                   "gap_seconds": l.gap_seconds} for l in links if l.from_id in shown and l.to_id in shown],
        "entities": {kind: sorted(v for k, v in entities if k == kind) for kind in sorted({k for k, _ in entities})},
        "related_incidents": _related(incident, db),
        "merged_from": db.scalars(select(Incident.incident_number).where(Incident.merged_into_id == incident.id).order_by(Incident.id)).all(),
    }


def _related(incident, db):
    """Incidents that share something with this one, but not enough to be the same attack."""
    here, there = aliased(IncidentMember), aliased(IncidentMember)
    found = {}
    for mine, other in ((DetectionLink.from_id, DetectionLink.to_id), (DetectionLink.to_id, DetectionLink.from_id)):
        rows = db.execute(select(Incident.id, Incident.incident_number, Incident.title, Incident.status, DetectionLink.shared)
                          .join(there, there.incident_id == Incident.id).join(DetectionLink, other == there.detection_id)
                          .join(here, here.detection_id == mine)
                          .where(here.incident_id == incident.id, Incident.id != incident.id).distinct())
        for id_, number, title, status, shared in rows:
            entry = found.setdefault(id_, {"id": id_, "incident_number": number, "title": title, "status": status, "shared": set()})
            entry["shared"] |= set(shared.split(","))
    return [{**r, "shared": sorted(r["shared"])} for _, r in sorted(found.items())]
