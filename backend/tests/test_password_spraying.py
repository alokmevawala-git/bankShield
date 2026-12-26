"""Password-spraying rule on an in-memory database with fixed timestamps (P3.6)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.rules.password_spraying import MIN_IPS_PER_USER, MIN_USERS_PER_IP, WINDOW_HOURS, evaluate_password_spraying
from app.models.telemetry import SecurityEvent

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
IP = "203.0.113.7"


@pytest.fixture
def login():
    """login(minute, user, ip, ok) stores one login event and returns the name of the rule it triggers, if any."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(minute, user, ip=IP, ok=False):
        e = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=user,
                          event_type="login_success" if ok else "login_failed", resource="/api/v1/auth/login")
        db.add(e)
        db.commit()
        result = evaluate_password_spraying(e, db)
        return result and result["rule_name"]

    yield add
    db.close()
    engine.dispose()


def test_fires_at_the_threshold_and_not_before(login):
    fired = [login(i, f"user{i}") for i in range(MIN_USERS_PER_IP + 1)]
    assert fired == [None] * (MIN_USERS_PER_IP - 1) + ["PASSWORD_SPRAYING_SUSPECTED"] * 2


def test_slow_spray_inside_the_window_fires(login):
    gap = WINDOW_HOURS * 60 // MIN_USERS_PER_IP
    assert [login(i * gap, f"user{i}") for i in range(MIN_USERS_PER_IP)][-1] == "PASSWORD_SPRAYING_SUSPECTED"


def test_failures_outside_the_window_do_not_count(login):
    gap = WINDOW_HOURS * 60 // (MIN_USERS_PER_IP - 2)
    assert not any(login(i * gap, f"user{i}") for i in range(3 * MIN_USERS_PER_IP))


def test_one_user_failing_repeatedly_is_not_spraying(login):
    assert not any(login(i, name) for i, name in enumerate(["alice", "ALICE", "Alice"] * 5))


def test_office_of_mistyping_users_is_not_flagged(login):
    for i in range(50):
        assert login(10 * i, f"user{i}") is None
        login(10 * i + 1, f"user{i}", ok=True)


def test_typo_by_a_known_user_is_not_flagged_during_a_spray(login):
    login(0, "resident", ok=True)
    assert [login(1 + i, f"user{i}") for i in range(MIN_USERS_PER_IP)][-1]
    assert login(30, "resident") is None


def test_one_successful_guess_does_not_hide_the_spray(login):
    for i in range(MIN_USERS_PER_IP):
        login(i, f"user{i}")
    login(10, "user0", ok=True)
    assert login(11, "another") == "PASSWORD_SPRAYING_SUSPECTED"


def test_one_user_from_many_addresses(login):
    fired = [login(i, "victim", ip=f"203.0.113.{i + 1}") for i in range(MIN_IPS_PER_USER)]
    assert fired == [None] * (MIN_IPS_PER_USER - 1) + ["DISTRIBUTED_LOGIN_GUESSING"]


def test_travelling_user_who_logs_in_is_not_flagged(login):
    for i in range(3 * MIN_IPS_PER_USER):
        ip = f"192.0.2.{i + 1}"
        assert login(2 * i, "traveller", ip=ip) is None
        login(2 * i + 1, "traveller", ip=ip, ok=True)


def test_other_events_are_ignored(login):
    for i in range(MIN_USERS_PER_IP):
        login(i, f"user{i}")
    assert login(20, "someone", ok=True) is None
    assert login(21, None) is None
