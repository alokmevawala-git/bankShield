"""Replay a generated stream in strict timestamp order.

offline: in-process, SQLite in memory. No server, no PostgreSQL. Uses the real detection engine and risk scoring.
live:    HTTP POST to a running BankShield /api/v1/events (PostgreSQL). Events are sent one at a time, in order.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def assert_ordered(events):
    ts = [e["timestamp"] for e in events]
    if any(a > b for a, b in zip(ts, ts[1:])):
        raise AssertionError("events are not in timestamp order")


def replay_offline(events):
    """Returns (detections, incidents). detections: list of dicts keyed by lab_id."""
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
    from app.models.incident import Incident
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
            rs = db.query(RiskScore).filter(RiskScore.detection_id == d.id).first()
            dets.append({"lab_id": e["lab_id"], "timestamp": e["timestamp"].isoformat(), "rule_name": d.rule_name,
                         "severity": d.severity, "risk": float(rs.composite_score) if rs else None})
    incidents = db.query(Incident).count()
    db.close()
    return dets, incidents


def replay_live(events, base_url="http://127.0.0.1:8000/api/v1", token=None):
    """POST each event in order. Requires a running backend. Returns detections_triggered counts per lab_id."""
    import httpx
    assert_ordered(events)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    counts = {}
    with httpx.Client(timeout=10.0, headers=headers) as c:
        for e in events:
            body = {k: e[k] for k in ("source", "event_type", "username", "source_ip", "resource", "severity", "metadata")}
            body["timestamp"] = e["timestamp"].isoformat()
            r = c.post(f"{base_url}/events", json=body)
            r.raise_for_status()
            counts[e["lab_id"]] = r.json().get("detections_triggered", 0)
    return counts
