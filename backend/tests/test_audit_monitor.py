"""Somebody is told when the audit log is broken (G49). SQLite logs of their own; the real log is never changed."""
import logging
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.audit import monitor as module
from app.audit.digest import DigestFile
from app.audit.monitor import AuditMonitor
from app.audit.verify import Report
from app.core.config import settings
from app.core.database import Base, get_db
from app.core.middleware import IPSFirewallCache
from app.main import app
from app.models.audit import AuditLog
from app.models.user import User
from tests.conftest import session

STATUS = "/api/v1/audit/status"


@pytest.fixture
def make_db(tmp_path, monkeypatch):
    monkeypatch.setattr("app.audit.verify.RETRY_SECONDS", 0)
    engine = create_engine(f"sqlite:///{tmp_path / 'log.db'}", connect_args={"check_same_thread": False},
                           execution_options={"audit_digests": DigestFile(tmp_path / "log.jsonl", "11" * 32)})
    Base.metadata.create_all(engine, tables=[AuditLog.__table__, User.__table__])
    make = sessionmaker(bind=engine, autoflush=False)
    with make() as db:
        for role in ("analyst", "manager", "administrator"):
            db.add(User(username=role, email=f"{role}@example.com", hashed_password="x", role=role))
        for n in range(5):
            db.add(AuditLog(actor_username="manager", action="AUTH_LOGIN", resource="/x", result="SUCCESS", ip_address="192.0.2.1", details={"n": n}))
            db.commit()
    yield make
    engine.dispose()


@pytest.fixture
def monitor():
    m = AuditMonitor()
    yield m
    m.stop()


def edit(make_db, result):
    with make_db() as db:
        db.execute(text("UPDATE audit_logs SET result = :r WHERE id = 3"), {"r": result})
        db.commit()


def lines(caplog):
    return [r.levelname for r in caplog.records if r.name == "bankshield.audit"]


def test_a_change_is_reported_once_and_stays_visible_after_it_was_undone(make_db, monitor, caplog):
    caplog.set_level(logging.WARNING)
    assert monitor.state()["status"] == "waiting"
    monitor.check(make_db)
    assert monitor.state()["status"] == "intact" and monitor.state()["broken_at"] is None and lines(caplog) == []
    edit(make_db, "FAILURE")
    monitor.check(make_db)
    monitor.check(make_db)
    seen = monitor.state()
    assert seen["status"] == "broken" and "Row 3" in seen["message"] and seen["broken_at"] and lines(caplog) == ["ERROR"]
    edit(make_db, "SUCCESS")
    monitor.check(make_db)
    assert monitor.state()["status"] == "intact" and monitor.state()["broken_at"] == seen["broken_at"]
    assert lines(caplog) == ["ERROR", "WARNING"]


def test_the_thread_finds_a_change_by_itself(make_db, monitor, monkeypatch):
    monkeypatch.setattr(module, "FIRST_SECONDS", 0)
    monkeypatch.setattr(settings, "AUDIT_CHECK_MINUTES", 0.0005)
    monitor.start(make_db)
    _wait(lambda: monitor.state()["status"] == "intact")
    edit(make_db, "FAILURE")
    _wait(lambda: monitor.state()["status"] == "broken")
    monitor.stop()
    assert not monitor._thread.is_alive()


def _wait(condition):
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def test_a_check_that_crashes_is_an_alarm(make_db, monitor, monkeypatch):
    """An attacker who can make the check fail must not stay unnoticed."""
    monkeypatch.setattr(module, "verify", lambda db: 1 / 0)
    monitor.check(make_db)
    assert monitor.state()["status"] == "failed"


def test_a_missing_table_is_an_alarm_and_not_an_outage(schema, monitor):
    monitor.check(sessionmaker(bind=schema))
    assert monitor.state()["status"] == "failed"


def test_an_outage_keeps_the_last_result(make_db, monitor):
    edit(make_db, "FAILURE")
    monitor.check(make_db)
    before = monitor.state()

    def down():
        raise OperationalError("SELECT 1", {}, Exception("down"))
    monitor.check(down)
    assert monitor.state() == before


def test_a_break_that_is_gone_at_the_second_look_is_no_alarm(make_db, monitor, monkeypatch):
    answers = [Report().broken("content", "once"), Report()]
    monkeypatch.setattr(module, "verify", lambda db: answers.pop(0))
    monitor.check(make_db)
    assert monitor.state()["status"] == "intact" and monitor.state()["broken_at"] is None


def test_unsigned_rows_are_reported(make_db, monitor, caplog):
    with make_db() as db:
        db.connection().get_execution_options()["audit_digests"].path.unlink()
    monitor.check(make_db)
    assert monitor.state()["status"] == "unsigned" and lines(caplog) == ["WARNING"]


def test_the_check_can_be_switched_off_but_not_silently(make_db, monitor, monkeypatch, caplog):
    monkeypatch.setattr(settings, "AUDIT_CHECK_MINUTES", 0)
    monitor.start(make_db)
    assert monitor._thread is None and monitor.state()["status"] == "off" and lines(caplog) == ["WARNING"]


def test_managers_are_told_and_asking_writes_no_rows(make_db, monkeypatch):
    def override():
        with make_db() as db:
            yield db
    monkeypatch.setitem(app.dependency_overrides, get_db, override)
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: True))
    monitor = AuditMonitor()
    monkeypatch.setattr("app.api.v1.audit.monitor", monitor)
    client = TestClient(app, client=("192.0.2.70", 5000))

    def rows():
        with make_db() as db:
            return db.query(AuditLog).count()
    before = rows()
    assert client.get(STATUS).status_code == 401
    assert client.get(STATUS, headers=session("manager")).json()["status"] == "waiting"
    edit(make_db, "FAILURE")
    monitor.check(make_db)
    for role in ("manager", "administrator"):
        assert client.get(STATUS, headers=session(role)).json()["status"] == "broken"
    assert rows() == before
    assert client.get(STATUS, headers=session("analyst")).status_code == 403
    # A check by hand counts too
    edit(make_db, "SUCCESS")
    assert client.get("/api/v1/audit/verify", headers=session("manager")).json()["status"] == "intact"
    assert client.get(STATUS, headers=session("manager")).json()["status"] == "intact"
