"""What people do in the console leaves an audit record (G52, G60). The database is in memory."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base, get_db
from app.core.middleware import IPSFirewallCache
from app.main import app
from app.models.audit import AuditLog
from app.models.detection import Detection
from app.models.incident import Incident, IncidentNote
from app.models.telemetry import SecurityEvent
from app.models.user import User
from tests.conftest import INGEST_HEADERS, session

API = "/api/v1"
ADDRESS = "192.0.2.70"
MADE_UP = "198.51.100.77"


@pytest.fixture
def make_db(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    make = sessionmaker(bind=engine, autoflush=False)

    def override():
        with make() as db:
            yield db
    monkeypatch.setitem(app.dependency_overrides, get_db, override)
    # The block list of the real database plays no part here
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: True))
    with make() as db:
        for role in ("analyst", "manager", "administrator"):
            db.add(User(username=role, email=f"{role}@example.com", hashed_password="x", role=role))
        db.add(SecurityEvent(id=1, source="web", event_type="web_request", source_ip=MADE_UP, resource="/"))
        db.flush()
        db.add(Detection(id=1, event_id=1, rule_name="SQL_INJECTION_INDICATOR", severity="high", confidence_score=0.9, description="d"))
        db.flush()
        db.add(Incident(id=1, detection_id=1, incident_number="INC-1", title="t", description="d", status="NEW", severity="HIGH"))
        db.commit()
    yield make
    IPSFirewallCache.remove(MADE_UP)


@pytest.fixture
def client(make_db):
    return TestClient(app, client=(ADDRESS, 5000), raise_server_exceptions=False)


def records(make_db):
    with make_db() as db:
        rows = db.query(AuditLog).order_by(AuditLog.id).all()
        db.expunge_all()
        return rows


def one(make_db):
    [row] = records(make_db)
    return row


def test_closing_an_alert_is_recorded_once(client, make_db):
    for _ in range(2):
        assert client.patch(f"{API}/detections/1/resolve", headers=session("analyst")).status_code == 200
    row = one(make_db)
    assert (row.actor_username, row.action, row.resource, row.result, row.ip_address) == (
        "analyst", "DETECTION_RESOLVED", f"{API}/detections/1/resolve", "SUCCESS", ADDRESS)
    assert row.details == {"rule_name": "SQL_INJECTION_INDICATOR", "severity": "high"}


def test_a_note_is_recorded_without_its_text(client, make_db):
    answer = client.post(f"{API}/incidents/1/notes", json={"note": "customer called"}, headers=session("analyst"))
    row = one(make_db)
    assert (row.actor_username, row.action, row.ip_address) == ("analyst", "INCIDENT_NOTE_ADDED", ADDRESS)
    assert row.details == {"note_id": answer.json()["note_id"], "incident_number": "INC-1"}


def test_no_action_without_its_record(client, make_db, monkeypatch):
    def unwritable(*_):
        raise OperationalError("insert", {}, Exception("disk full"))
    monkeypatch.setattr("app.models.audit.row_hash", unwritable)
    assert client.patch(f"{API}/detections/1/resolve", headers=session("analyst")).status_code >= 500
    assert client.post(f"{API}/incidents/1/notes", json={"note": "n"}, headers=session("analyst")).status_code >= 500
    for path in ("/audit", "/audit/verify"):
        assert client.get(API + path, headers=session("manager")).status_code >= 500  # and so nobody reads it unseen
    with make_db() as db:
        assert db.get(Detection, 1).is_resolved is False and db.query(IncidentNote).count() == 0


def test_reading_the_audit_log_is_recorded(client, make_db):
    listed = client.get(f"{API}/audit", params={"action": "auth_login", "limit": 5}, headers=session("manager")).json()
    assert listed == []
    assert client.get(f"{API}/audit/verify", headers=session("administrator")).json()["checked_rows"] == 1
    read, checked = records(make_db)
    assert (read.actor_username, read.action, read.resource, read.ip_address) == ("manager", "AUDIT_LOG_READ", f"{API}/audit", ADDRESS)
    assert read.details == {"skip": 0, "limit": 5, "action": "auth_login"}
    assert (checked.actor_username, checked.action) == ("administrator", "AUDIT_LOG_CHECKED")
    assert checked.details["checked_rows"] == 1


def test_a_very_long_filter_does_not_fill_the_log(client, make_db):
    client.get(f"{API}/audit", params={"actor": "x" * 5000 + "\n"}, headers=session("manager"))
    assert len(one(make_db).details["actor"]) == 100


@pytest.mark.parametrize("path", ["/audit", "/audit?actor=manager", "/audit/verify"])
def test_a_refused_request_is_recorded(client, make_db, path):
    assert client.get(API + path, headers=session("analyst")).status_code == 403
    row = one(make_db)
    assert (row.actor_username, row.action, row.result, row.ip_address) == ("analyst", "ACCESS_DENIED", "DENIED", ADDRESS)
    assert row.resource == API + path.partition("?")[0]
    assert row.details == {"method": "GET", "role": "analyst"}


def test_a_role_without_any_rights_is_refused_and_recorded_everywhere(client, make_db):
    with make_db() as db:
        db.add(User(username="guest", email="g@example.com", hashed_password="x", role="customer"))
        db.commit()
    paths = ["/events", "/detections", "/incidents", "/ips/blocked", "/grc/matrix", "/risk/entities", "/audit"]
    assert {client.get(API + p, headers=session("guest")).status_code for p in paths} == {403}
    assert [r.resource for r in records(make_db)] == [API + p for p in paths]


def test_a_refused_approval_is_recorded(client, make_db):
    """The one place where the role is checked inside the action and not at the door."""
    assert client.patch(f"{API}/incidents/1/status", json={"status": "closed"}, headers=session("analyst")).status_code == 403
    row = one(make_db)
    assert (row.actor_username, row.action, row.result, row.ip_address) == ("analyst", "ACCESS_DENIED", "DENIED", ADDRESS)
    assert row.details == {"method": "PATCH", "role": "analyst", "wanted": "CLOSED", "incident_number": "INC-1"}
    with make_db() as db:
        assert db.get(Incident, 1).status == "NEW"


def test_strangers_cannot_write_into_the_log(client, make_db):
    for headers in ({}, {"Authorization": "Bearer made-up"}, INGEST_HEADERS, session("nobody")):
        assert client.get(f"{API}/audit", headers=headers).status_code == 401
    assert client.post(f"{API}/events", json={}, headers=session("analyst")).status_code == 401
    assert records(make_db) == []


def test_actions_name_the_address_of_the_person(client, make_db):
    """It used to be 127.0.0.1 for incidents, and the blocked address for blocks."""
    client.patch(f"{API}/incidents/1/status", json={"status": "TRIAGED"}, headers=session("analyst"))
    client.post(f"{API}/ips/block", json={"ip_address": MADE_UP, "reason": "r"}, headers=session("analyst"))
    client.delete(f"{API}/ips/unblock/{MADE_UP}", headers=session("analyst"))
    rows = records(make_db)
    assert [r.action for r in rows] == ["INCIDENT_STATUS_TRANSITION", "IPS_IP_QUARANTINED", "IPS_IP_UNBLOCKED"]
    assert {r.ip_address for r in rows} == {ADDRESS}
    assert {r.resource for r in rows[1:]} == {f"{API}/ips/blocked/{MADE_UP}"}


def test_every_request_that_changes_something_was_thought_about():
    """A new one fails here until it writes a record, or a reason stands next to it."""
    recorded = {("PATCH", "/detections/{detection_id}/resolve"), ("PATCH", "/incidents/{incident_id}/status"),
                ("POST", "/incidents/{incident_id}/notes"), ("POST", "/incidents/{incident_id}/verdict"), ("POST", "/ips/block"), ("DELETE", "/ips/unblock/{ip_address}"),
                ("POST", "/auth/login"), ("POST", "/auth/mfa/verify"), ("POST", "/auth/session/logout")}
    not_recorded = {("POST", "/events"),                # stored as an event
                    ("POST", "/auth/mfa/setup"),        # counts only after /mfa/verify, which is recorded
                    ("POST", "/auth/session/refresh")}  # every 15 minutes; a reused token is recorded
    found = {(method.upper(), path.removeprefix(API)) for path, methods in app.openapi()["paths"].items() for method in methods}
    assert {f for f in found if f[0] != "GET"} == recorded | not_recorded
