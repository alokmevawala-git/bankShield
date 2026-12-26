"""Insider bulk-access rule on an in-memory database with fixed timestamps (P3.8)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.rules.insider_bulk_access import MIN_RECORDS, MIN_RESOURCES, RECORDS_WINDOW_HOURS, evaluate_insider_bulk_access
from app.models.telemetry import SecurityEvent

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def read():
    """read(minute, resource, records, user, event_type) stores one event and returns the name of the rule it triggers, if any."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(minute, resource="/customers/1", records=None, user="analyst", event_type="data_access"):
        e = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="api", source_ip="192.0.2.241", username=user,
                          event_type=event_type, resource=resource, metadata_json=None if records is None else {"records": records})
        db.add(e)
        db.commit()
        result = evaluate_insider_bulk_access(e, db)
        return result and result["rule_name"]

    yield add
    db.close()
    engine.dispose()


def test_record_total_fires_at_the_threshold_and_not_before(read):
    assert [read(i, records=MIN_RECORDS // 4) for i in range(5)] == [None] * 3 + ["INSIDER_BULK_ACCESS"] * 2


def test_one_large_export_fires(read):
    assert read(0, "/export", records=MIN_RECORDS, event_type="data_export") == "INSIDER_BULK_ACCESS"


def test_records_outside_the_window_do_not_count(read):
    assert not any(read(i * (RECORDS_WINDOW_HOURS * 60 + 1), records=MIN_RECORDS - 1) for i in range(4))


def test_many_resources_without_a_record_count(read):
    fired = [read(i, f"/customers/{i}") for i in range(MIN_RESOURCES)]
    assert fired == [None] * (MIN_RESOURCES - 1) + ["INSIDER_BULK_ACCESS"]


def test_reading_one_resource_again_and_again_is_not_bulk(read):
    assert not any(read(i / 10, records=1) for i in range(5 * MIN_RESOURCES))


def test_normal_working_day_is_not_flagged(read):
    assert not any(read(5 * i, f"/customers/{i}", records=10) for i in range(96))


def test_users_are_counted_separately(read):
    assert not any(read(i / 10, f"/customers/{i}", records=10, user=f"staff{i % 10}") for i in range(10 * MIN_RESOURCES - 10))


def test_other_events_are_ignored(read):
    assert read(0, records=MIN_RECORDS, event_type="web_request") is None
    assert read(1, records=MIN_RECORDS, user=None) is None
    assert read(2, records="many") is None
