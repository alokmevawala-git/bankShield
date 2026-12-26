"""Replay a generated stream in strict timestamp order.

offline: in-process, SQLite in memory. No server, no PostgreSQL. Uses the real detection engine and risk scoring.
live:    HTTP POST to a running BankShield /api/v1/events (PostgreSQL). Events are sent one at a time, in order.
"""
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def assert_ordered(events):
    ts = [e["timestamp"] for e in events]
    if any(a > b for a, b in zip(ts, ts[1:])):
        raise AssertionError("events are not in timestamp order")


def open_replay(events):
    """Runs the events through the real engine on a new in-memory database. Returns (database session, detections)."""
    assert_ordered(events)
    sys.path.insert(0, str(ROOT / "backend"))
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.core.database import Base
    import app.models  # noqa: F401  registers all tables
    import app.models.ips  # noqa: F401  (blocked_ips is not re-exported by app.models)
    from app.detection.engine import process_security_event
    from app.models.detection import Detection, RiskScore
    from app.models.telemetry import SecurityEvent

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False)()
    dets = []
    for e in events:
        row = SecurityEvent(timestamp=e["timestamp"], source=e["source"], event_type=e["event_type"], username=e["username"],
                            source_ip=e["source_ip"], resource=e["resource"], severity=e["severity"].lower(), metadata_json=e["metadata"])
        db.add(row)
        db.commit()
        db.refresh(row)
        for d in process_security_event(row.id, db):
            if d.rule_name == "ANALYSIS_INCOMPLETE":  # the server survives a crashed part, an experiment must not
                raise RuntimeError(f"Part of the analysis crashed on event {row.id}, so the results would be wrong")
            rs = db.query(RiskScore).filter(RiskScore.detection_id == d.id).first()
            dets.append({"lab_id": e["lab_id"], "detection_id": d.id, "timestamp": e["timestamp"].isoformat(), "rule_name": d.rule_name,
                         "severity": d.severity, "risk": float(rs.composite_score) if rs else None})
    return db, dets


def replay_offline(events):
    """Returns (detections, incidents). detections: list of dicts keyed by lab_id."""
    db, dets = open_replay(events)
    from app.models.correlation import IncidentMember
    from app.models.incident import Incident
    member_of = dict(db.query(IncidentMember.detection_id, IncidentMember.incident_id).all())
    for d in dets:
        d["incident_id"] = member_of.get(d.pop("detection_id"))
    incidents = db.query(Incident).filter(Incident.merged_into_id.is_(None)).count()
    db.close()
    return dets, incidents


def _live_engine():
    """Engine for the lab's own use, built from backend/.env (the backend reads .env relative to its CWD, the lab may not run there)."""
    from dotenv import dotenv_values
    from sqlalchemy import create_engine
    cfg = dotenv_values(ROOT / "backend" / ".env")
    host, db = cfg.get("POSTGRES_SERVER", "localhost"), cfg.get("POSTGRES_DB", "bankshield")
    if host not in ("localhost", "127.0.0.1") or db != "bankshield":
        raise RuntimeError(f"Refusing live reset: only the local 'bankshield' database is allowed (got {db}@{host}).")
    url = (f"postgresql+psycopg2://{cfg['POSTGRES_USER']}:{cfg['POSTGRES_PASSWORD']}"
           f"@127.0.0.1:{cfg.get('POSTGRES_PORT', '5432')}/{db}")
    return create_engine(url)


# Event-derived tables only. Users, accounts, controls (the seed data) are kept.
RESET_TABLES = ["risk_contributions", "entity_risk", "detection_links", "detection_entities", "incident_members", "risk_scores", "incident_notes", "incidents", "detections", "blocked_ips", "security_events"]


def reset_live_db():
    """Empty the event-derived tables of the local bankshield database and restart their ids."""
    from sqlalchemy import text
    eng = _live_engine()
    with eng.begin() as c:
        c.execute(text("TRUNCATE " + ", ".join(RESET_TABLES) + " RESTART IDENTITY CASCADE"))
    eng.dispose()


def replay_live(events, base_url="http://127.0.0.1:8000/api/v1", token=None):
    """POST each event in order to a running backend, then read the result back from PostgreSQL.
    Returns (detections, incidents), the same shape as replay_offline. Call reset_live_db() first for a clean run.
    token: the ingestion service token; by default the one in backend/.env."""
    import httpx
    from sqlalchemy import text
    assert_ordered(events)
    if not token:
        from dotenv import dotenv_values
        token = os.environ.get("INGEST_TOKEN") or dotenv_values(ROOT / "backend" / ".env").get("INGEST_TOKEN")
    if not token:
        raise RuntimeError("No ingestion token. Create one with: python scripts/ingest_token.py")
    headers = {"Authorization": f"Bearer {token}"}
    by_event_id = {}
    with httpx.Client(timeout=10.0, headers=headers) as c:
        for e in events:
            body = {k: e[k] for k in ("source", "event_type", "username", "source_ip", "resource", "severity", "metadata")}
            body["timestamp"] = e["timestamp"].isoformat()
            while (r := c.post(f"{base_url}/events", json=body)).status_code == 429:  # too fast: the event was not stored
                time.sleep(0.2)
            r.raise_for_status()
            by_event_id[r.json()["event_id"]] = e
    eng = _live_engine()
    with eng.connect() as c:
        rows = c.execute(text(
            "SELECT d.event_id, d.rule_name, d.severity, r.composite_score, m.incident_id "
            "FROM detections d LEFT JOIN risk_scores r ON r.detection_id = d.id "
            "LEFT JOIN incident_members m ON m.detection_id = d.id ORDER BY d.id")).all()
        incidents = c.execute(text("SELECT count(*) FROM incidents WHERE merged_into_id IS NULL")).scalar()
    eng.dispose()
    dets = []
    for event_id, rule, sev, risk, incident_id in rows:
        e = by_event_id.get(event_id)
        if e is None:
            continue
        dets.append({"lab_id": e["lab_id"], "timestamp": e["timestamp"].isoformat(), "rule_name": rule,
                     "severity": sev, "risk": float(risk) if risk is not None else None, "incident_id": incident_id})
    return dets, incidents
