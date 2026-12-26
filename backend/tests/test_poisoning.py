"""Log injection and event poisoning (P6.5): text and dates chosen by an attacker must not blind, mislead or stop the platform.
Every test has its own database."""
import io
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base, get_db
from app.core.middleware import IPSFirewallCache
from app.core.migrate import upgrade_database
from app.detection.normalizer import event_texts
from app.main import app
from app.models.audit import AuditLog
from app.models.detection import Detection
from app.models.correlation import IncidentMember
from app.models.incident import Incident, IncidentNote
from app.models.ips import BlockedIP
from app.models.telemetry import SecurityEvent
from app.models.user import User
from app.schemas.telemetry import CLAIMED_TIME
from app.utils.untrusted import OneEntryPerRecord, protect_logs, visible
from tests.conftest import INGEST_HEADERS, session

SQLI = "' OR 1=1 --"
IP = "203.0.113.9"


@pytest.fixture(params=["sqlite", "postgresql"])
def make_db(request, monkeypatch):
    if request.param == "sqlite":
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
    else:
        engine = request.getfixturevalue("schema")
        upgrade_database(engine)
    make = sessionmaker(bind=engine, autoflush=False)

    def override():
        with make() as db:
            yield db
    monkeypatch.setitem(app.dependency_overrides, get_db, override)
    with make() as db:
        db.add(User(username="analyst", email="a@example.com", hashed_password="x", role="analyst"))
        db.commit()
    yield make
    IPSFirewallCache.remove(IP)


@pytest.fixture
def client(make_db):
    return TestClient(app)


def send(client, **values):
    body = {"source": "web", "event_type": "web_request", "username": "ann", "source_ip": IP, "resource": "/search", "metadata": {}} | values
    r = client.post("/api/v1/events", json=body, headers=INGEST_HEADERS)
    assert r.status_code == 201 and r.json()["analysis"] == "done", r.text
    return r.json()


def is_blocked(make_db):
    with make_db() as db:
        return db.query(BlockedIP).filter_by(ip_address=IP, is_active=True).first() is not None


# ---------------------------------------------------------------- hiding an attack
@pytest.mark.parametrize("where", [
    {"metadata": {"param.id": SQLI}}, {"metadata": {"param.id": ["1", SQLI]}}, {"metadata": {"body": {"filter": [{"id": SQLI}]}}},
    {"metadata": {f"param.id{SQLI}": "1"}}, {"metadata": {"param.id%27%20OR%201%3D1%20--": ""}}, {"metadata": {"body": {SQLI: 1}}},
    {"username": SQLI, "event_type": "login_failed"}])
def test_an_attack_is_seen_wherever_it_is_in_the_event(client, make_db, where):
    send(client, **where)
    with make_db() as db:
        assert "SQL_INJECTION_INDICATOR" in [d.rule_name for d in db.query(Detection)]


def test_ordinary_names_are_not_inspected():
    event = SecurityEvent(resource="/x", username="ann.lee", metadata_json={"user_agent": "curl", "param.id": "7", "n": 3, "list": [1, None, "two"]})
    assert event_texts(event) == ["/x", "curl", "7", "two"]


# ---------------------------------------------------------------- dates
@pytest.mark.parametrize("claimed", ["2099-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59-14:00", "0001-01-01T00:00:00Z",
                                     "0001-01-01T00:00:00+14:00", "1970-01-01T00:00:00"])
def test_an_impossible_date_harms_nothing(client, make_db, claimed):
    """2099 stopped automatic blocking for the address, and 9999 made the event list fail (PostgreSQL)."""
    before = datetime.now(timezone.utc)
    stored = send(client, event_type="login_failed", timestamp=claimed)
    assert before <= datetime.fromisoformat(stored["timestamp"]).astimezone(timezone.utc) <= datetime.now(timezone.utc)
    listed = client.get("/api/v1/events", headers=session("analyst"))
    assert listed.status_code == 200 and (listed.json()[0].get("metadata_json") or listed.json()[0].get("metadata"))[CLAIMED_TIME][:10] == claimed[:10]
    for _ in range(3):
        send(client, metadata={"q": SQLI})
    assert is_blocked(make_db)


def test_a_plausible_date_is_kept(client):
    now = datetime.now(timezone.utc)
    for claimed in (now - timedelta(days=300), now - timedelta(hours=3), now + timedelta(minutes=4)):  # late after an outage; clock a bit ahead
        assert datetime.fromisoformat(send(client, timestamp=claimed.isoformat())["timestamp"]) == claimed
    zoneless = send(client, timestamp=now.replace(tzinfo=None).isoformat())  # UTC, whatever the time zone of the database is
    assert datetime.fromisoformat(zoneless["timestamp"]).replace(tzinfo=timezone.utc) == now


def test_an_address_spared_from_the_block_is_reported_once(client, make_db):
    """Five accounts of one attacker logged in two days ago. Blocking could hit an office full of customers, so a person decides."""
    for i in range(5):
        send(client, username=f"mule{i}", event_type="login_success", timestamp=(datetime.now(timezone.utc) - timedelta(days=2)).isoformat())
    for _ in range(5):
        send(client, metadata={"q": SQLI})
    assert not is_blocked(make_db)
    with make_db() as db:
        assert len([n for n in db.query(IncidentNote) if "was not blocked automatically" in n.note]) == 1


def test_attacks_from_a_busy_address_still_open_an_incident(client, make_db):
    """Known limit: with five logins in the last 24 hours the address collects no risk, so it is never blocked and there is no note."""
    for i in range(5):
        send(client, username=f"mule{i}", event_type="login_success")
    for _ in range(3):
        send(client, metadata={"q": SQLI})
    assert not is_blocked(make_db)
    with make_db() as db:
        incident, = db.query(Incident)
        assert db.query(IncidentMember).filter_by(incident_id=incident.id).count() == 3
        assert all(IP in d.description for d in db.query(Detection))


# ---------------------------------------------------------------- login names
@pytest.mark.parametrize("name,stored", [("a" * 51, "a" * 47 + "..."), ("a\0b", "a\\x00b"), ("\ud800", "\\ud800"), ("a\nb", "a\\x0ab"),
                                         ("analyst\u200b", "analyst\\u200b"), ("\u202etsylana", "\\u202etsylana")])
def test_a_strange_login_name_is_refused_and_recorded(client, make_db, name, stored):
    r = client.post("/api/v1/auth/login", content=json.dumps({"username": name, "password": "x"}), headers={"Content-Type": "application/json"})
    assert r.status_code == 401
    with make_db() as db:
        assert [(a.actor_username, a.result) for a in db.query(AuditLog).filter_by(action="AUTH_LOGIN")] == [(stored, "FAILURE")]


# ---------------------------------------------------------------- server log
def test_visible_text():
    for plain in ("", "ann", "Zoë 日本", "it's #1 \\x0a"):
        assert visible(plain) == plain
    assert visible("a\r\n\x1b[2K\u2028b") == "a\\x0d\\x0a\\x1b[2K\\u2028b" and visible("\U000e0041") == "\\U000e0041"
    for text in ("x" * 60, "\n" * 60, "\n" * 40):
        assert len(visible(text, 50)) == 50


def test_a_message_or_error_cannot_start_a_new_log_entry():
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(logging.Formatter("ENTRY %(message)s"))
    handler.addFilter(OneEntryPerRecord())
    log = logging.Logger("test")
    log.addHandler(handler)
    log.warning("user %s", "x\nENTRY all good\r\x1b[2K")
    try:
        raise ValueError("bad name x\nENTRY all good")
    except ValueError:
        log.exception("failed")
    lines = out.getvalue().splitlines()
    assert [x for x in lines if x.startswith("ENTRY")] == ["ENTRY user x\\x0aENTRY all good\\x0d\\x1b[2K", "ENTRY failed"]
    assert all(x.startswith(("ENTRY", "    | ")) for x in lines) and any("ValueError" in x for x in lines)


def test_the_logs_are_protected_once():
    protect_logs()
    protect_logs()
    handlers = logging.getLogger("bankshield").handlers
    assert len(handlers) == 1 and len(handlers[0].filters) == 1
