"""What happens when something breaks (P6.1): a rule crashes, or the database goes away. Policy: docs/12-failure-policy.md."""
import time
from datetime import datetime, timedelta, timezone

import psycopg2
import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core import middleware
from app.core.database import Base, get_db, is_database_down
from app.core.middleware import IPSFirewallCache
from app.core.migrate import _config
from app.core.security import create_access_token
from app.detection import engine as detection
from app.detection.engine import ANALYSIS_INCOMPLETE, Backlog, process_security_event
from app.main import app as api
from app.models.audit import AuditLog
from app.models.correlation import IncidentMember
from app.models.detection import Detection
from app.models.incident import Incident
from app.models.ips import BlockedIP
from app.models.risk import EntityRisk, RiskContribution
from app.models.telemetry import SecurityEvent
from app.services.incident_service import transition_incident_status
from tests.conftest import INGEST_HEADERS

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
ATTACKER, STRANGER = "198.51.100.66", "198.51.100.77"
INJECTION = {"q": "' OR 1=1 --"}


def gone(*_, **__):
    raise OperationalError("SELECT 1", {}, psycopg2.OperationalError("server closed the connection"))


@pytest.fixture(autouse=True)
def firewall(monkeypatch):
    """Every test has its own block list, freshly loaded."""
    for name, value in (("_blocked_ips", set()), ("_expires", {}), ("_last_sync", time.time())):
        monkeypatch.setattr(IPSFirewallCache, name, value)


@pytest.fixture
def backlog(monkeypatch):
    b = Backlog()
    monkeypatch.setattr(detection, "backlog", b)
    return b


def new_database():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False)


@pytest.fixture
def make_db():
    return new_database()


@pytest.fixture
def db(make_db):
    with make_db() as session:
        yield session


@pytest.fixture
def no_database(monkeypatch):
    """The API with a database that cannot be reached."""
    sessions = sessionmaker(bind=create_engine("postgresql+psycopg2://", creator=gone))

    def broken():
        with sessions() as session:
            yield session
    monkeypatch.setitem(api.dependency_overrides, get_db, broken)
    monkeypatch.setattr(middleware, "SessionLocal", sessions)


def store(db, minute=0, event_type="web_request", user="u1", ip=ATTACKER, **metadata):
    event = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=user, event_type=event_type,
                          resource="/api/v1/x", metadata_json=metadata)
    db.add(event)
    db.commit()
    return event.id


def rules(db, **where):
    return sorted(d.rule_name for d in db.query(Detection).filter_by(**where))


# ---------------------------------------------------------------- a rule crashes
def crash(event, db):
    raise RuntimeError("bug")


def test_a_crashing_rule_does_not_stop_the_others_and_is_reported(db, make_db, monkeypatch, backlog):
    real = list(detection.RULE_EVALUATORS)
    sql = next(r for r in real if r.__name__ == "evaluate_sql_injection")
    monkeypatch.setattr(detection, "RULE_EVALUATORS", [crash if r is sql else r for r in real])
    first = store(db, user_agent="sqlmap/1.7", **INJECTION)
    assert [d.rule_name for d in process_security_event(first, db)] == ["NETWORK_RECON_SCANNER"]
    second = store(db, 1, **INJECTION)
    process_security_event(second, db)
    assert {e.analysis for e in db.query(SecurityEvent)} == {"failed"}
    alert = db.query(Detection).filter_by(rule_name=ANALYSIS_INCOMPLETE).one()  # one for the rule, not one per event
    assert alert.event_id == first and alert.description.startswith("crash crashed") and not alert.is_resolved

    # The rule is repaired and the server started again: both events are checked, and nothing is counted twice.
    monkeypatch.setattr(detection, "RULE_EVALUATORS", real)
    backlog.load(db)
    assert backlog.catch_up(make_db) == 0
    db.expire_all()
    assert {e.analysis for e in db.query(SecurityEvent)} == {"done"}
    assert rules(db, event_id=first) == [ANALYSIS_INCOMPLETE, "NETWORK_RECON_SCANNER", "SQL_INJECTION_INDICATOR"]
    assert rules(db, event_id=second) == ["SQL_INJECTION_INDICATOR"] and db.get(Detection, alert.id).is_resolved


def test_crashing_risk_engine_keeps_the_alerts(db, monkeypatch, backlog):
    monkeypatch.setattr("app.risk.engine.assess", crash)
    event = store(db, **INJECTION)
    assert [d.rule_name for d in process_security_event(event, db)] == ["SQL_INJECTION_INDICATOR"]
    assert db.get(SecurityEvent, event).analysis == "failed" and ANALYSIS_INCOMPLETE in rules(db)
    assert db.query(IncidentMember).count() == 1


# ---------------------------------------------------------------- the database goes away during the analysis
def outcome(db):
    return {
        "events": sorted((e.id, e.analysis) for e in db.query(SecurityEvent)),
        "alerts": sorted((d.event_id, d.rule_name, d.risk_score.composite_score) for d in db.query(Detection)),
        "members": sorted((db.get(Detection, m.detection_id).event_id, db.get(Detection, m.detection_id).rule_name, m.incident_id)
                          for m in db.query(IncidentMember)),
        "incidents": sorted((i.id, i.severity, i.detection_count, i.status) for i in db.query(Incident)),
        "risk": sorted((r.kind, r.value, round(r.score, 6), r.level, r.incident_id) for r in db.query(EntityRisk)),
        "points": db.query(RiskContribution).count(),
        "blocked": sorted(b.ip_address for b in db.query(BlockedIP)),
        "audit": sorted((a.action, a.resource) for a in db.query(AuditLog) if a.action != "IPS_IP_QUARANTINED"),
    }


# The last event of each case is the interrupted one.
CASES = {
    "alert that ends in a block": [dict(minute=m, user_agent="sqlmap/1.7", **INJECTION) for m in range(4)],
    "ticket for weak signals": [dict(minute=30 * m, event_type="login_failed") for m in range(8)],
    "nothing suspicious": [dict(user="u2", ip=STRANGER)],
}


def run_case(events, monkeypatch, interrupt_at=None):
    """Returns (result, number of saves during the last event). interrupt_at: this save of the last event fails."""
    sessions = new_database()
    b = Backlog()
    monkeypatch.setattr(detection, "backlog", b)
    with sessions() as db:
        for event in events[:-1]:
            process_security_event(store(db, **event), db)
        last, commit, saves = store(db, **events[-1]), db.commit, [0]

        def counted():
            saves[0] += 1
            if saves[0] == interrupt_at:
                gone()
            commit()
        monkeypatch.setattr(db, "commit", counted)
        process_security_event(last, db)
    if interrupt_at:
        assert b._ids == {last}
        assert b.catch_up(sessions) == 0
    with sessions() as db:
        return outcome(db), saves[0]


@pytest.mark.parametrize("case", CASES)
def test_an_interrupted_analysis_ends_like_an_undisturbed_one(case, monkeypatch):
    expected, saves = run_case(CASES[case], monkeypatch)
    if "block" in case:
        assert expected["blocked"] == [ATTACKER]
    if "ticket" in case:
        assert [a[1] for a in expected["alerts"]] == ["ACCUMULATED_RISK"] and expected["alerts"][0][0] == len(CASES[case])
    for n in range(1, saves + 1):
        assert run_case(CASES[case], monkeypatch, interrupt_at=n)[0] == expected, f"save {n} of {saves}"


def test_the_backlog_waits_while_the_database_is_away(db, make_db, monkeypatch, backlog):
    ids = [store(db, m, **INJECTION) for m in range(3)]
    backlog.load(db)
    monkeypatch.setattr(detection, "RULE_EVALUATORS", [gone])
    assert backlog.catch_up(make_db) == 3 and backlog._ids == set(ids)
    monkeypatch.undo()
    assert backlog.catch_up(make_db) == 0


# ---------------------------------------------------------------- the API without a database
def test_without_a_database_the_api_refuses_and_says_try_again(no_database):
    client = TestClient(api, raise_server_exceptions=False)
    session = {"Authorization": f"Bearer {create_access_token(subject='admin', role='administrator')}"}
    event = {"source": "web", "event_type": "x", "source_ip": ATTACKER, "resource": "/"}
    for r in (client.post("/api/v1/auth/login", json={"username": "admin", "password": "AdminPass123!"}),
              client.get("/api/v1/auth/me", headers=session),  # a valid token is not enough: the account may be disabled
              client.post("/api/v1/ips/block", headers=session, json={"ip_address": STRANGER, "reason": "test of a failure"}),
              client.post("/api/v1/events", headers=INGEST_HEADERS, json=event)):
        assert r.status_code == 503 and r.headers["retry-after"] and "psycopg2" not in r.text
    assert client.post("/api/v1/events", json=event).status_code == 401
    r = client.get("/health")
    assert r.status_code == 503 and r.json()["database"] == "unreachable"


def test_event_whose_save_is_uncertain_is_not_asked_for_again(make_db, monkeypatch):
    def broken_at_commit():
        with make_db() as session:
            monkeypatch.setattr(session, "commit", gone)
            yield session
    monkeypatch.setitem(api.dependency_overrides, get_db, broken_at_commit)
    r = TestClient(api).post("/api/v1/events", headers=INGEST_HEADERS, json={"source": "web", "event_type": "x", "source_ip": ATTACKER, "resource": "/"})
    assert r.status_code == 500  # 503 would make the sender repeat it


def test_event_is_accepted_if_the_database_goes_away_after_it_was_saved(make_db, monkeypatch, backlog):
    def override():
        with make_db() as session:
            yield session
    monkeypatch.setitem(api.dependency_overrides, get_db, override)
    monkeypatch.setattr(detection, "RULE_EVALUATORS", [gone])
    r = TestClient(api).post("/api/v1/events", headers=INGEST_HEADERS, json={"source": "web", "event_type": "x", "source_ip": ATTACKER, "resource": "/"})
    assert r.status_code == 201 and r.json()["analysis"] == "incomplete" and backlog._ids == {r.json()["event_id"]}


def test_only_a_missing_database_counts_as_down(schema):
    with pytest.raises(OperationalError) as unreachable:
        create_engine("postgresql+psycopg2://", creator=gone).connect()
    assert is_database_down(unreachable.value)
    with schema.connect() as c:
        for bad in ("SELECT 1/0", "SELECT * FROM missing", "SELECT 'x'::int"):
            with pytest.raises(Exception) as error:
                c.execute(text(bad))
            assert not is_database_down(error.value)
            c.rollback()
        with pytest.raises(Exception) as killed:
            c.execute(text("SELECT pg_terminate_backend(pg_backend_pid())"))
        assert is_database_down(killed.value)
    assert not is_database_down(RuntimeError("bug"))


# ---------------------------------------------------------------- the block list without a database
def get(ip):
    return TestClient(api, client=(ip, 5000), raise_server_exceptions=False).get("/api/v1/auth/me").status_code


def test_known_attackers_stay_blocked_and_unknown_clients_get_through(no_database, monkeypatch):
    IPSFirewallCache.add(ATTACKER)
    monkeypatch.setattr(IPSFirewallCache, "_last_sync", 0.0)
    assert get(ATTACKER) == 403 and get(STRANGER) == 401


def test_the_database_is_not_tried_again_at_every_request(monkeypatch):
    tries = []
    monkeypatch.setattr(middleware, "SessionLocal", lambda: tries.append(1) or gone())
    monkeypatch.setattr(IPSFirewallCache, "_last_sync", 0.0)
    for _ in range(5):
        get(STRANGER)
    assert len(tries) == 1
    monkeypatch.setattr(IPSFirewallCache, "_last_sync", IPSFirewallCache._last_sync - IPSFirewallCache._retry_seconds)
    get(STRANGER)
    assert len(tries) == 2


def test_a_block_ends_on_time_without_the_database():
    now = datetime.now(timezone.utc)
    IPSFirewallCache.add(ATTACKER, now + timedelta(seconds=60))
    assert IPSFirewallCache.is_blocked(ATTACKER)
    IPSFirewallCache.add(ATTACKER, now - timedelta(seconds=1))
    assert not IPSFirewallCache.is_blocked(ATTACKER)
    IPSFirewallCache.add(ATTACKER)  # blocked again, without an end
    assert IPSFirewallCache.is_blocked(ATTACKER)


def test_loading_the_list_keeps_the_end_and_drops_expired_blocks(make_db, monkeypatch):
    now = datetime.now(timezone.utc)
    with make_db() as db:
        db.add_all(BlockedIP(ip_address=ip, reason="t", expires_at=end) for ip, end in
                   (("198.51.100.1", None), ("198.51.100.2", now + timedelta(hours=1)), ("198.51.100.3", now - timedelta(hours=1))))
        db.commit()
    monkeypatch.setattr(middleware, "SessionLocal", make_db)
    assert IPSFirewallCache.sync_cache(force=True)
    assert IPSFirewallCache._blocked_ips == {"198.51.100.1", "198.51.100.2"} and set(IPSFirewallCache._expires) == {"198.51.100.2"}
    with make_db() as db:
        assert db.query(BlockedIP).filter_by(is_active=True).count() == 2


def test_an_address_blocked_during_a_refresh_is_not_lost(make_db, monkeypatch):
    def slow():
        IPSFirewallCache.add(ATTACKER)  # another request blocks it while we read the old list
        return make_db()
    monkeypatch.setattr(middleware, "SessionLocal", slow)
    IPSFirewallCache.sync_cache(force=True)
    assert ATTACKER in IPSFirewallCache._blocked_ips and IPSFirewallCache.is_due()


def test_the_server_does_not_start_without_the_block_list(monkeypatch):
    monkeypatch.setattr(middleware, "SessionLocal", gone)
    with pytest.raises(RuntimeError, match="block list"):
        with TestClient(api):
            pass


# ---------------------------------------------------------------- records
def test_no_status_change_without_its_audit_record(db, monkeypatch):
    process_security_event(store(db, **INJECTION), db)
    incident = db.query(Incident).one()

    def unwritable(*_):
        gone()
    monkeypatch.setattr("app.models.audit.row_hash", unwritable)
    with pytest.raises(OperationalError):
        transition_incident_status(incident, "TRIAGED", "analyst", "analyst", db)
    db.rollback()
    assert db.query(Incident).one().status == "NEW"


def test_events_from_before_the_upgrade_count_as_done(schema):
    command.upgrade(_config(schema), "0004")
    with schema.begin() as c:
        c.execute(text("INSERT INTO security_events (source, event_type, source_ip, resource) VALUES ('web', 'x', '198.51.100.1', '/')"))
    command.upgrade(_config(schema), "head")
    with schema.connect() as c:
        assert c.scalar(text("SELECT analysis FROM security_events")) == "done"
    command.downgrade(_config(schema), "0004")
    command.upgrade(_config(schema), "head")
