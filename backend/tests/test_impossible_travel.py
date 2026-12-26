"""Impossible-travel rule on an in-memory database with fixed timestamps (P3.5, made-up locations)."""
from datetime import datetime, timedelta, timezone
from math import pi

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.rules.impossible_travel import Place, distance_km, evaluate_impossible_travel, locate
from app.models.telemetry import SecurityEvent
from app.services.ips_service import AUTO_BAN_RISK_THRESHOLD
from app.services.risk_service import SEVERITY_WEIGHTS

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
PUNE, PUNE_2, BUCHAREST, UNKNOWN = "192.0.2.20", "192.0.2.99", "198.51.100.9", "10.0.0.5"


@pytest.fixture
def login():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(minute, ip, user="alice", event_type="login_success", metadata=None):
        e = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=user,
                          event_type=event_type, resource="/api/v1/auth/login", metadata_json=metadata)
        db.add(e)
        db.commit()
        return evaluate_impossible_travel(e, db)

    yield add
    db.close()
    engine.dispose()


def test_locations_and_distance():
    assert locate(PUNE).city == "Pune" and locate(UNKNOWN) is None and locate("not an ip") is None
    # Exact on a sphere of radius 6371 km: the equator to a pole is a quarter circle, opposite points are half a circle.
    assert distance_km(Place("", 0, 0), Place("", 90, 0)) == pytest.approx(6371 * pi / 2)
    assert distance_km(Place("", 0, 0), Place("", 0, 180)) == pytest.approx(6371 * pi)
    assert distance_km(locate(PUNE), locate(BUCHAREST)) == distance_km(locate(BUCHAREST), locate(PUNE)) > 5000


def test_far_login_minutes_later_fires(login):
    assert login(0, PUNE) is None
    assert login(20, BUCHAREST)["rule_name"] == "IMPOSSIBLE_TRAVEL"


def test_same_moment_in_two_places_fires(login):
    login(0, PUNE)
    assert login(0, BUCHAREST)


def test_enough_time_to_fly_does_not_fire(login):
    login(0, PUNE)
    assert login(8 * 60, BUCHAREST) is None


def test_same_city_and_other_users_do_not_fire(login):
    login(0, PUNE)
    assert login(1, PUNE_2) is None
    assert login(2, BUCHAREST, user="bob") is None


def test_username_case_does_not_matter(login):
    login(0, PUNE)
    assert login(5, BUCHAREST, user="ALICE")


def test_unknown_address_is_skipped_not_trusted(login):
    login(0, PUNE)
    assert login(5, UNKNOWN) is None
    assert login(10, BUCHAREST)


def test_failed_logins_do_not_count(login):
    login(0, PUNE)
    assert login(5, BUCHAREST, event_type="login_failed") is None
    assert login(10, PUNE) is None


def test_location_claimed_inside_the_event_is_ignored(login):
    login(0, PUNE, metadata={"geo": {"city": "Pune", "lat": 18.52, "lon": 73.86}})
    assert login(1, PUNE, metadata={"geo": {"city": "Bucharest", "lat": 44.43, "lon": 26.10}}) is None


def test_alert_alone_never_reaches_auto_quarantine(login):
    login(0, PUNE)
    result = login(5, BUCHAREST)
    highest = SEVERITY_WEIGHTS[result["severity"]] + result["confidence_score"] * 25 + 20 + 15  # largest asset and actor weights
    assert highest < AUTO_BAN_RISK_THRESHOLD
