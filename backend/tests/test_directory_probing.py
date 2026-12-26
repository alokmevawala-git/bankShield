"""The directory probing rule counts from the time of the event, not from the server's clock (G57)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.rules.rule_network_recon import evaluate_network_recon
from app.models.telemetry import SecurityEvent


@pytest.fixture
def probe():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(moment, resource="/.env"):
        e = SecurityEvent(timestamp=moment, source="web", source_ip="203.0.113.9", event_type="web_request", severity="info",
                          resource=resource, metadata_json={"user_agent": "Mozilla/5.0"})
        db.add(e)
        db.commit()
        found = evaluate_network_recon(e, db)
        return found and found["rule_name"]

    yield add
    db.close()
    engine.dispose()


@pytest.mark.parametrize("age", [timedelta(0), timedelta(hours=1), timedelta(days=200)])
def test_five_fast_probes_are_found_however_late_the_events_arrive(probe, age):
    start = datetime.now(timezone.utc) - age - timedelta(seconds=30)
    assert [probe(start + timedelta(seconds=2 * i)) for i in range(5)] == [None] * 4 + ["NETWORK_RECON_FUZZING"]


def test_slow_probes_and_later_events_do_not_count(probe):
    start = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
    assert not any(probe(start + timedelta(minutes=i)) for i in range(8))
    assert probe(start - timedelta(days=1)) is None  # everything stored so far happened after this one


def test_ordinary_pages_do_not_alert(probe):
    start = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
    assert not any(probe(start + timedelta(seconds=i), "/api/v1/accounts") for i in range(10))
