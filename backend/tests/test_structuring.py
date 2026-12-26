"""Structuring and mule fan-in on an in-memory database with fixed timestamps (P3.7)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.metadata import number
from app.detection.rules.structuring import MIN_SENDERS, MIN_TRANSFERS, WINDOW_HOURS, evaluate_structuring
from app.models.telemetry import SecurityEvent

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def pay():
    """pay(minute, amount, user, source, dest) stores one transfer and returns the name of the rule it triggers, if any."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(minute, amount, user="alice", source="ACC-1", dest="ACC-9", event_type="funds_transferred"):
        e = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="api", source_ip="192.0.2.7", username=user,
                          event_type=event_type, resource="/api/v1/banking/transfer",
                          metadata_json={"amount": amount, "source_account": source, "destination_account": dest})
        db.add(e)
        db.commit()
        result = evaluate_structuring(e, db)
        return result and result["rule_name"]

    yield add
    db.close()
    engine.dispose()


def test_structuring_fires_at_the_threshold_and_not_before(pay):
    assert [pay(i, 9500) for i in range(MIN_TRANSFERS + 1)] == [None] * (MIN_TRANSFERS - 1) + ["STRUCTURING_SUSPECTED"] * 2


def test_different_destinations_do_not_hide_structuring(pay):
    assert [pay(i, 9500, dest=f"ACC-9{i}") for i in range(MIN_TRANSFERS)][-1] == "STRUCTURING_SUSPECTED"


def test_one_user_with_several_accounts(pay):
    assert [pay(i, 9500, source=f"ACC-{i}") for i in range(MIN_TRANSFERS)][-1] == "STRUCTURING_SUSPECTED"


def test_one_account_with_several_users(pay):
    assert [pay(i, 9500, user=f"user{i}") for i in range(MIN_TRANSFERS)][-1] == "STRUCTURING_SUSPECTED"


def test_transfers_outside_the_window_do_not_count(pay):
    gap = WINDOW_HOURS * 60 // (MIN_TRANSFERS - 1) + 1
    assert not any(pay(i * gap, 9500) for i in range(3 * MIN_TRANSFERS))


def test_ordinary_and_over_limit_amounts_are_not_structuring(pay):
    assert not any(pay(i, amount) for i, amount in enumerate([400, 7999, 10000, 25000, 9500, 3000, 9500]))


def test_fan_in_fires_at_the_threshold_and_not_before(pay):
    fired = [pay(i, 3000, user=f"user{i}", source=f"ACC-{i}", dest="MULE") for i in range(MIN_SENDERS)]
    assert fired == [None] * (MIN_SENDERS - 1) + ["MULE_FAN_IN_SUSPECTED"]


def test_one_sender_paying_often_is_not_fan_in(pay):
    assert not any(pay(i, 3000) for i in range(3 * MIN_SENDERS))


def test_small_bills_to_one_account_are_not_fan_in(pay):
    assert not any(pay(i, 200, user=f"user{i}", source=f"ACC-{i}", dest="UTILITY") for i in range(100))


def test_five_senders_below_the_limit_in_total_are_not_fan_in(pay):
    assert not any(pay(i, 1500, user=f"user{i}", source=f"ACC-{i}") for i in range(MIN_SENDERS))


def test_refused_transfers_do_not_count(pay):
    assert not any(pay(i, 9500, event_type="transfer_refused") for i in range(MIN_TRANSFERS))
    assert pay(10, 9500) is None


@pytest.mark.parametrize("bad", [None, "abc", "nan", "inf", -9500, True, [9500], {"a": 1}])
def test_unusable_amounts_are_ignored(pay, bad):
    assert number({"amount": bad}, "amount") == 0
    assert pay(0, bad) is None
    assert [pay(1 + i, 9500) for i in range(MIN_TRANSFERS)][-1] == "STRUCTURING_SUSPECTED"


def test_unusable_accounts_and_metadata_are_ignored(pay):
    assert not any(pay(i, 3000, user=None, source=["x"], dest={"y": 1}) for i in range(MIN_SENDERS))
    assert number(None, "amount") == number(["amount"], "amount") == 0
