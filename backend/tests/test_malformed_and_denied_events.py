"""Events the original rules handled wrongly: transfers with a broken amount (I21) and refused reads of the audit trail (I7)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.database import Base
from app.detection.engine import process_security_event
from app.models.telemetry import SecurityEvent

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
AUDIT = "/api/v1/audit"


@pytest.fixture
def send():
    """send(event_type, ...) stores one event, runs the whole engine on it and returns the names of the alerts."""
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    def add(event_type, resource="/api/v1/banking/transfer", metadata=None, second=0, severity="info", user="carol"):
        event = SecurityEvent(timestamp=START + timedelta(seconds=second), source="api", source_ip="192.0.2.20", username=user,
                              event_type=event_type, resource=resource, severity=severity, metadata_json=metadata)
        db.add(event)
        db.commit()
        return {d.rule_name for d in process_security_event(event.id, db)}

    yield add
    db.close()
    engine.dispose()


@pytest.mark.parametrize("amount", ["abc", "", None, [], {}, "nan", "inf", -5, True, "1e999"])
def test_a_broken_amount_is_analysed_and_raises_no_alert(send, amount):
    assert send("funds_transferred", metadata={"amount": amount, "source_account": "S1", "destination_account": "D1"}) == set()


def test_metadata_that_is_not_an_object_is_analysed(send):
    assert send("funds_transferred", metadata=["amount", 35000]) == set()


@pytest.mark.parametrize("amount", [35000, "35000"])
def test_a_large_transfer_still_alerts(send, amount):
    assert "TRANSACTION_ANOMALY_HIGH_VALUE" in send("funds_transferred", metadata={"amount": amount})


def test_a_burst_of_broken_amounts_still_counts_as_a_burst(send):
    fired = [send("funds_transferred", metadata={"amount": "abc"}, second=i) for i in range(4)]
    assert "TRANSACTION_VELOCITY_BURST" not in fired[2]
    assert "TRANSACTION_VELOCITY_BURST" in fired[3]


@pytest.mark.parametrize("user", [None, ""])
def test_transfers_without_a_user_name_are_not_counted_as_one_person(send, user):
    fired = [send("funds_transferred", metadata={"amount": 50}, second=i, user=user) for i in range(5)]
    assert all("TRANSACTION_VELOCITY_BURST" not in f for f in fired)
    assert "TRANSACTION_ANOMALY_HIGH_VALUE" in send("funds_transferred", metadata={"amount": 35000}, second=6, user=user)


@pytest.mark.parametrize("resource", [AUDIT, f"{AUDIT}?limit=10", "/api/v1/admin/users"])
def test_a_refused_privileged_request_alerts(send, resource):
    assert "PRIVILEGED_ACCESS_ABUSE" in send("unauthorized_access_attempt", resource, severity="high", user="analyst")


@pytest.mark.parametrize("event_type, resource, severity", [
    ("data_access", f"{AUDIT}/customers/7", "low"),
    ("data_access", AUDIT, "high"),  # someone with the right role reading the audit trail
    ("unauthorized_access_attempt", "/api/v1/accounts/12", "high"),
])
def test_other_requests_do_not_alert_as_privilege_abuse(send, event_type, resource, severity):
    assert "PRIVILEGED_ACCESS_ABUSE" not in send(event_type, resource, severity=severity, user="analyst")
