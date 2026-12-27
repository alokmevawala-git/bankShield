"""Correlation parts that need PostgreSQL: migrations, parallel alerts and the API (P4)."""
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import select, text

import app.models  # noqa: F401
from app.core.database import Base, SessionLocal
from app.core.migrate import _config, require_current, upgrade_database
from app.core.config import settings
from app.main import app as api
from app.models.correlation import DetectionEntity, IncidentMember
from tests.conftest import INGEST_HEADERS, new_address, session

client = TestClient(api)


def test_new_database_matches_the_models(schema):
    with pytest.raises(RuntimeError, match="seed.py"):
        require_current(schema)
    upgrade_database(schema)
    require_current(schema)
    with schema.connect() as c:
        assert compare_metadata(MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata) == []


def test_database_from_before_alembic_keeps_its_incidents(schema):
    command.upgrade(_config(schema), "0001")
    with schema.begin() as c:
        c.execute(text("DROP TABLE alembic_version"))
        c.execute(text("INSERT INTO security_events (id, timestamp, source, event_type, source_ip, resource) "
                       "VALUES (1, '2026-03-02 09:00+00', 'web', 'web_request', '198.51.100.1', '/x')"))
        c.execute(text("INSERT INTO detections (id, event_id, rule_name, description, severity, confidence_score) "
                       "VALUES (1, 1, 'SQL_INJECTION_INDICATOR', 'x', 'high', 0.9)"))
        c.execute(text("INSERT INTO incidents (id, detection_id, incident_number, title, status, severity) "
                       "VALUES (1, 1, 'INC-1', 'x', 'NEW', 'HIGH')"))
    upgrade_database(schema)
    require_current(schema)
    with schema.connect() as c:
        row = c.execute(text("SELECT m.incident_id, i.detection_count, i.first_seen FROM incident_members m JOIN incidents i ON i.id = m.incident_id")).one()
    assert tuple(row) == (1, 1, datetime(2026, 3, 2, 9, tzinfo=timezone.utc))


def _headers():
    return session("analyst")


def _send(user, ip, event_type="web_request", resource="/api/v1/search?q=' OR 1=1--", **metadata):
    r = client.post("/api/v1/events", headers=INGEST_HEADERS, json={
        "source": "web", "event_type": event_type, "username": user, "source_ip": ip, "resource": resource, "metadata": metadata})
    assert r.status_code == 201 and r.json()["detections_triggered"] >= 1


def _incidents_of(user, headers):
    with SessionLocal() as db:
        ids = db.scalars(select(IncidentMember.incident_id).join(DetectionEntity, DetectionEntity.detection_id == IncidentMember.detection_id)
                         .where(DetectionEntity.kind == "user", DetectionEntity.value == user).distinct()).all()
    return [client.get(f"/api/v1/incidents/{i}/chain", headers=headers).json() for i in ids]


def test_parallel_alerts_open_one_incident():
    user = f"par{uuid.uuid4().hex[:12]}"
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: _send(user, new_address()), range(12)))
    (chain,) = _incidents_of(user, _headers())
    assert chain["alert_count"] == 12


def test_parallel_alerts_open_one_incident_with_version_2(monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_VERSION", 2)
    user = f"par{uuid.uuid4().hex[:12]}"
    owner = {"source": "web", "event_type": "login_success", "username": user, "source_ip": new_address(), "resource": "/login"}
    assert client.post("/api/v1/events", headers=INGEST_HEADERS, json=owner).status_code == 201  # so all alerts below come from somebody else
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: _send(user, new_address()), range(12)))
    (chain,) = _incidents_of(user, _headers())
    assert chain["alert_count"] == 12


def test_chain_api():
    user, ip, headers = f"api{uuid.uuid4().hex[:12]}", new_address(), _headers()
    _send(user, ip, resource="/api/v1/x", user_agent="gobuster/3.5")
    _send(user, ip)
    _send(user, ip, "funds_transferred", "/api/v1/banking/transfer", amount=20000, source_account=user, destination_account="ACC-M")
    (chain,) = _incidents_of(user, headers)
    assert [s["tactic"] for s in chain["stages"]] == ["reconnaissance", "initial-access", "impact"]
    assert chain["is_chain"] and len(chain["main_path"]) == 3 and all(link["shared"] for link in chain["links"])
    assert client.get(f"/api/v1/incidents/{chain['incident_id']}", headers=headers).json()["incident"]["detection_count"] == 3
    assert client.get("/api/v1/incidents/999999999/chain", headers=headers).status_code == 404
    assert client.get(f"/api/v1/incidents/{chain['incident_id']}/chain").status_code in (401, 403)


def test_a_hidden_nul_character_is_refused_and_not_a_server_fault():
    """G62: it gave HTTP 500. Needs PostgreSQL, because SQLite accepts such text."""
    user = f"nul-{uuid.uuid4().hex[:8]}"
    _send(user, new_address())
    [chain] = _incidents_of(user, _headers())
    path = f"/api/v1/incidents/{chain['incident_id']}"
    assert client.post(f"{path}/notes", json={"note": "a\x00b"}, headers=_headers()).status_code == 422
    assert client.get("/api/v1/events", params={"source_ip": "192.0.2.1\x00"}, headers=_headers()).status_code == 422
    assert client.post(f"{path}/notes", json={"note": "ab"}, headers=_headers()).status_code < 300
    with pytest.raises(ValueError, match="other"):
        api.exception_handlers[ValueError](None, ValueError("other"))
