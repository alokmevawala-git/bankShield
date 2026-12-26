"""Correlation engine on an in-memory database with fixed timestamps (P4)."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.config import settings
from app.core.database import Base
from app.correlation import engine as correlation
from app.correlation.config import ACTIVE
from app.correlation.entities import normalize_ip
from app.correlation.kill_chain import can_follow, main_path
from app.detection.attack_tags import ATTACK_TAGS
from app.models.audit import AuditLog
from app.models.correlation import DetectionLink, IncidentMember
from app.models.detection import Detection
from app.models.incident import Incident, IncidentNote
from app.models.telemetry import SecurityEvent
from app.services.chain_service import build_chain
from app.services.incident_service import transition_incident_status
from app.services.risk_service import calculate_and_store_risk

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
HOUR = 60
A, B = "198.51.100.1", "198.51.100.2"
SCAN, BRUTE, SPRAY = "NETWORK_RECON_SCANNER", "BRUTE_FORCE_SUSPECTED", "PASSWORD_SPRAYING_SUSPECTED"
ADMIN, SQLI, FRAUD = "PRIVILEGED_ACCESS_ABUSE", "SQL_INJECTION_INDICATOR", "TRANSACTION_ANOMALY_HIGH_VALUE"


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def alert(db):
    """alert(minute, rule, user, ip) stores an event with one detection and returns the detection id."""
    def add(minute, rule, user=None, ip=A, severity="high", event_type=None, event_id=None, **metadata):
        if event_id is None:
            event_type = event_type or ("login_failed" if ATTACK_TAGS[rule].tactic == "credential-access" else "web_request")
            event = SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=user,
                                  event_type=event_type, resource="/api/v1/auth/login", metadata_json=metadata)
            db.add(event)
            db.commit()
            event_id = event.id
        detection = Detection(event_id=event_id, rule_name=rule, description="test", severity=severity, confidence_score=0.9)
        db.add(detection)
        db.commit()
        calculate_and_store_risk(detection.id, db)
        return detection.id
    return add


@pytest.fixture
def incident(db):
    """incident(detection id) returns its incident, or None."""
    def get(detection_id):
        db.expire_all()
        member = db.get(IncidentMember, detection_id)
        return member and db.get(Incident, member.incident_id)
    return get


@pytest.fixture
def logins(db):
    def add(ip, users, minute=0):
        db.add_all(SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=f"staff{i}",
                                 event_type="login_success", resource="/login") for i in range(users))
        db.commit()
    return add


def open_incidents(db):
    db.expire_all()
    return db.query(Incident).filter(Incident.merged_into_id.is_(None)).order_by(Incident.id).all()


# ---- grouping
def test_multi_stage_attack_becomes_one_ordered_chain(db, alert, incident):
    ids = [alert(0, SCAN), alert(5, BRUTE, "victim"), alert(9, ADMIN, "victim"), alert(20, FRAUD, "victim", ip=B)]
    (only,) = open_incidents(db)
    assert {incident(i).id for i in ids} == {only.id} and only.detection_count == 4
    assert correlation.ordered_tactics(only) == ["reconnaissance", "credential-access", "privilege-escalation", "impact"]
    assert only.title == "Attack chain: reconnaissance > credential access > privilege escalation > impact"
    assert build_chain(only, 200, db)["main_path"] == ids


def test_unrelated_alerts_stay_apart(db, alert):
    alert(0, SQLI, "alice", ip=A)
    alert(1, SQLI, "bob", ip=B)
    assert len(open_incidents(db)) == 2


def test_window(db, alert):
    alert(0, SQLI)
    alert(ACTIVE.window_hours * HOUR, SQLI)
    assert len(open_incidents(db)) == 1
    alert(2 * ACTIVE.window_hours * HOUR + 1, SQLI)
    assert len(open_incidents(db)) == 2


def test_incident_does_not_grow_past_the_longest_span(db, alert):
    for day in range(0, int(ACTIVE.max_span_days) + 4, 2):
        alert(day * 24 * HOUR, SQLI)
    assert len(open_incidents(db)) == 2


def test_two_rules_on_one_event_share_an_incident(db, alert, incident):
    first = alert(0, BRUTE, "x")
    second = alert(0, SPRAY, event_id=db.get(Detection, first).event_id)
    assert incident(first).id == incident(second).id and incident(first).detection_count == 2


def test_alerts_that_arrive_late_are_placed_by_event_time(db, alert, incident):
    fraud, scan = alert(30, FRAUD, "victim"), alert(0, SCAN)
    assert incident(fraud).id == incident(scan).id
    assert correlation.ordered_tactics(incident(scan)) == ["reconnaissance", "impact"]


def test_low_risk_alert_joins_when_a_serious_one_follows(db, alert, incident):
    quiet = alert(0, "NETWORK_RECON_ACTIVITY", severity="low")
    assert incident(quiet) is None and open_incidents(db) == []
    serious = alert(10, SQLI)
    assert incident(quiet).id == incident(serious).id and incident(quiet).detection_count == 2


def test_severity_rises_with_the_worst_alert(db, alert, incident):
    first = alert(0, SQLI)
    assert incident(first).severity == "HIGH"
    alert(1, ADMIN, severity="critical")
    assert incident(first).severity == "CRITICAL"


# ---- weak evidence and over-grouping
def test_one_sprayed_name_does_not_join_two_attacks(db, alert, incident):
    spray, fraud = alert(0, SPRAY, "victim", ip=A), alert(5, FRAUD, "victim", ip=B)
    assert incident(spray).id != incident(fraud).id
    (related,) = build_chain(incident(fraud), 200, db)["related_incidents"]
    assert related["id"] == incident(spray).id and related["shared"] == ["user"]


def test_guessing_one_user_is_strong_evidence_for_that_user(db, alert, incident):
    ids = [alert(i / 10, BRUTE, "victim", ip=A) for i in range(5)]
    assert incident(alert(5, FRAUD, "victim", ip=B)).id == incident(ids[-1]).id


def test_spray_from_several_addresses_is_merged_after_enough_shared_users(db, alert, incident):
    first = [alert(i, SPRAY, f"user{i}", ip=A) for i in range(3)]
    second = [alert(10, SPRAY, "user0", ip=B)]
    assert incident(first[0]).id != incident(second[0]).id
    second += [alert(11 + i, SPRAY, f"user{1 + i}", ip=B) for i in range(ACTIVE.weak_merge_entities - 1)]
    assert {incident(i).id for i in first + second} == {incident(first[0]).id}
    merged = db.query(Incident).filter(Incident.status == "MERGED").one()
    assert merged.merged_into_id == incident(first[0]).id
    assert incident(first[0]).detection_count == len(first + second)
    assert db.query(AuditLog).filter(AuditLog.action == "INCIDENT_MERGED").count() == 1


def test_office_address_does_not_join_different_people(db, alert, logins):
    logins(A, ACTIVE.shared_ip_users)
    alert(5, FRAUD, "staff0")
    alert(6, FRAUD, "staff1")
    assert len(open_incidents(db)) == 2


def test_family_address_still_links(db, alert, logins):
    logins(A, ACTIVE.shared_ip_users - 1)
    alert(5, FRAUD, "staff0")
    alert(6, FRAUD, "staff1")
    assert len(open_incidents(db)) == 1


def test_customers_paying_one_shop_are_not_joined(db, alert):
    alert(0, FRAUD, "alice", ip=A, source_account="ACC-1", destination_account="SHOP")
    alert(1, FRAUD, "bob", ip=B, source_account="ACC-2", destination_account="SHOP")
    assert len(open_incidents(db)) == 2


def test_mule_account_joins_its_senders(db, alert):
    for i in range(3):
        alert(i, "MULE_FAN_IN_SUSPECTED", f"user{i}", ip=f"198.51.100.{i + 1}", source_account=f"ACC-{i}", destination_account="MULE")
    assert len(open_incidents(db)) == 1


def test_ignored_address_never_links(db, alert, monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_IGNORED_IPS", [A])
    alert(0, SQLI)
    alert(1, SQLI)
    assert len(open_incidents(db)) == 2


def test_unusable_values_never_link(db, alert):
    for i in range(3):
        alert(i, SQLI, ip="unknown", session_id=["x"], source_account=7, destination_account="")
    assert len(open_incidents(db)) == 3


def test_ip_spellings():
    assert normalize_ip("::ffff:198.51.100.1") == normalize_ip(" 198.51.100.1 ") == "198.51.100.1"
    assert normalize_ip("2001:DB8::0:1") == "2001:db8::1"
    assert normalize_ip("unknown") is normalize_ip(None) is None


# ---- tactic order
def test_implausible_order_is_related_but_not_grouped(db, alert, incident):
    fraud, scan = alert(0, FRAUD, "victim"), alert(30, SCAN)
    assert incident(fraud).id != incident(scan).id
    assert [r["id"] for r in build_chain(incident(scan), 200, db)["related_incidents"]] == [incident(fraud).id]


def test_transition_table():
    tactics = {t.tactic for t in ATTACK_TAGS.values()}
    assert all(can_follow("reconnaissance", t) and can_follow(t, t) and can_follow(t, "impact") for t in tactics)
    assert not any(can_follow(t, "reconnaissance") for t in tactics - {"reconnaissance"})
    assert not can_follow("impact", "initial-access") and can_follow(None, "reconnaissance") and can_follow("impact", None)


def test_main_path_prefers_more_tactics_then_smaller_gaps():
    nodes = [(1, "reconnaissance"), (2, "credential-access"), (3, "credential-access"), (4, "impact")]
    assert main_path(nodes, [(1, 2, 60), (1, 3, 90), (2, 4, 50), (3, 4, 5), (1, 4, 1)]) == [1, 3, 4]
    assert main_path([], []) == [] and main_path([(7, None)], []) == [7]


# ---- protecting the analyst's work
def test_closed_incident_is_not_reopened(db, alert, incident):
    first = alert(0, SQLI)
    transition_incident_status(incident(first), "CLOSED", "manager", "manager", db)
    second = alert(5, SQLI)
    assert incident(first).status == "CLOSED" and incident(first).detection_count == 1
    assert incident(second).id != incident(first).id


def two_sides(alert, incident, db, statuses):
    """Two incidents, then one alert that is strongly linked to both."""
    left, right = alert(0, SQLI, "alice", ip=A), alert(1, SQLI, "bob", ip=B)
    for detection_id, status in zip((left, right), statuses):
        if status != "NEW":
            transition_incident_status(incident(detection_id), status, "analyst", "analyst", db)
    return left, right, alert(2, SQLI, "alice", ip=B)


def test_the_incident_in_progress_survives_a_merge(db, alert, incident):
    left, right, bridge = two_sides(alert, incident, db, ("NEW", "TRIAGED"))
    assert incident(left).id == incident(right).id == incident(bridge).id
    assert incident(left).status == "TRIAGED" and incident(left).first_seen.replace(tzinfo=timezone.utc) == START


def test_two_incidents_in_progress_are_not_merged(db, alert, incident):
    left, right, bridge = two_sides(alert, incident, db, ("TRIAGED", "TRIAGED"))
    assert incident(left).id == incident(bridge).id != incident(right).id
    assert [r["id"] for r in build_chain(incident(left), 200, db)["related_incidents"]] == [incident(right).id]


def test_merged_incident_cannot_change_status(db, alert, incident):
    two_sides(alert, incident, db, ("NEW", "NEW"))
    merged = db.query(Incident).filter(Incident.status == "MERGED").one()
    with pytest.raises(ValueError):
        transition_incident_status(merged, "TRIAGED", "analyst", "analyst", db)


# ---- robustness
def test_a_fault_in_correlation_never_hides_an_alert(db, alert, incident, monkeypatch):
    def broken(*_args):
        raise RuntimeError("test")
    monkeypatch.setattr(correlation, "_link", broken)
    first, second = alert(0, SQLI), alert(1, SQLI)
    assert incident(first).id != incident(second).id
    assert incident(alert(2, SQLI, severity="low")) is None


def test_switched_off_means_one_incident_per_alert(db, alert, monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_ENABLED", False)
    for i in range(3):
        alert(i, SQLI)
    assert [i.detection_count for i in open_incidents(db)] == [1, 1, 1]


def test_correlating_twice_changes_nothing(db, alert, incident):
    detection = db.get(Detection, alert(0, SQLI))
    again = correlation.correlate(detection, detection.risk_score, True, db)
    assert again.id == incident(detection.id).id and again.detection_count == 1


def test_a_loud_attacker_keeps_the_graph_small(db, alert):
    for i in range(300):
        alert(i / 10, SQLI, "x")
    (only,) = open_incidents(db)
    assert only.detection_count == 300 and db.query(DetectionLink).count() == 299
    chain = build_chain(only, 50, db)
    assert chain["alert_count"] == 300 and len(chain["alerts"]) <= 51
