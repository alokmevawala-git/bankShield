"""Accumulated entity risk (P5), on an in-memory database with fixed timestamps."""
import random
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  registers all tables
from app.core.config import settings
from app.core.database import Base
from app.core.middleware import IPSFirewallCache
from app.detection.engine import process_security_event
from app.models.audit import AuditLog
from app.models.correlation import IncidentMember
from app.models.detection import Detection
from app.models.incident import Incident, IncidentNote
from app.models.ips import BlockedIP
from app.models.risk import EntityRisk, RiskContribution
from app.models.telemetry import SecurityEvent
from app.risk import engine as risk
from app.risk.config import ACTIVE, RiskConfig
from app.risk.model import State, add, breakdown, level
from app.services.incident_service import ACCUMULATED_RISK
from app.services.ips_service import IPSService, is_protected

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
A, B, HOME, UNKNOWN = "198.51.100.1", "198.51.100.2", "192.0.2.20", "10.0.0.5"
INJECTION = "/api/v1/x?q=; cat /etc/passwd"
C = RiskConfig(half_life_hours=24, ticket=60, escalate=120, quarantine=160)


@pytest.fixture(autouse=True)
def firewall(monkeypatch):
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", set())


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def send(db):
    """send(hour, type, ...) runs one event through detection and returns the names of the rules that fired."""
    def go(hour, event_type="web_request", user=None, ip=A, resource="/api/v1/profile", **metadata):
        event = SecurityEvent(timestamp=START + timedelta(hours=hour), source="web", source_ip=ip, username=user, event_type=event_type,
                              resource=resource, metadata_json=metadata)
        db.add(event)
        db.commit()
        return [d.rule_name for d in process_security_event(event.id, db)]
    return go


@pytest.fixture
def of(db):
    def get(kind, value):
        db.expire_all()
        return db.query(EntityRisk).filter_by(kind=kind, value=value).first()
    return get


# ---- the score
def test_points_fade_by_half_each_half_life():
    s = State()
    add(s, START, "R", "impact", 40, False, 0, C)
    add(s, START + timedelta(hours=24), "R", "impact", 40, False, 0, C)
    assert breakdown(s, C)["accumulated"] == pytest.approx(60) and s.sources["R"]["count"] == 2


def test_order_of_arrival_does_not_change_the_score():
    items = [(START + timedelta(hours=7 * i), f"R{i % 3}", ("impact", "collection", None)[i % 3], 10.0 + i, i % 2 == 0, i % 4) for i in range(9)]
    expected = None
    for seed in range(5):
        random.Random(seed).shuffle(items)
        s = State()
        for i in items:
            add(s, *i, C)
        result = breakdown(s, C)
        expected = expected or result
        assert result["score"] == pytest.approx(expected["score"]) and s.alert_events == 5


def test_each_part_of_the_score():
    s = State()
    add(s, START, "R1", "initial-access", 40, True, 0, C)
    assert breakdown(s, C)["score"] == 40
    add(s, START, "R2", "impact", 40, True, 2, C)
    assert breakdown(s, C) == {"accumulated": 80, "tactic_diversity": 20, "chain_context": 20, "score": 120, "tactics": ["impact", "initial-access"]}


def test_forgotten_entity_starts_again():
    s = State()
    add(s, START, "R", "impact", 80, True, 3, C)
    add(s, START + timedelta(days=60), "S", "impact", 10, False, 0, C)
    assert list(s.sources) == ["S"] and s.alert_events == 0 and breakdown(s, C)["score"] == pytest.approx(10)


@pytest.mark.parametrize("score, name", [(0, "NONE"), (59.9, "NONE"), (60, "TICKET"), (120, "ESCALATE"), (160, "QUARANTINE"), (999, "QUARANTINE")])
def test_levels(score, name):
    assert level(score, C) == name


# ---- weak signals and tickets
def test_slow_guessing_opens_one_ticket(db, send, of):
    fired = [send(h, "login_failed", "victim") for h in range(0, 24, 2)]
    assert sum(fired, []) == [ACCUMULATED_RISK]
    (incident,) = db.query(Incident).all()
    ticket = db.get(Detection, db.query(IncidentMember).one().detection_id)
    assert "LOGIN_FAILURE" in ticket.description and of("ip", A).incident_id == incident.id
    assert db.query(BlockedIP).count() == 0


def test_a_second_level_opens_no_second_ticket(db, send, of):
    for i in range(20):
        send(i, "login_failed", f"u{i % 3}")
    assert db.query(Detection).filter_by(rule_name=ACCUMULATED_RISK).count() == 1
    assert of("ip", A).level == "QUARANTINE" and db.query(Incident).one().severity == "CRITICAL"


def test_a_few_typing_errors_mean_nothing(db, send, of):
    for day in range(3):
        assert send(24 * day, "login_failed", "alice", HOME) == []
        assert send(24 * day + 0.01, "login_success", "alice", HOME) == []
    assert of("user", "alice").level == "NONE"


def test_different_weak_signals_add_up(send):
    send(0, "login_success", "victim", HOME)
    assert send(1, "login_success", "victim", UNKNOWN) == []  # no known location, so no impossible travel
    assert send(2, "funds_transferred", "victim", A, amount=6000, source_account="ACC-1", destination_account="ACC-2") == []
    assert send(3, "funds_transferred", "victim", A, amount=6000, source_account="ACC-1", destination_account="ACC-2") == [ACCUMULATED_RISK]


def test_new_address_needs_an_earlier_login_and_counts_once(send, of):
    send(0, "login_success", "alice", HOME)
    assert of("user", "alice") is None
    send(1, "login_success", "alice", UNKNOWN)
    send(2, "login_success", "alice", UNKNOWN)
    assert of("user", "alice").sources["NEW_ADDRESS_LOGIN"]["count"] == 1


def test_receiving_account_counts_each_sender_once(send, of):
    for hour, sender in enumerate(("a", "b", "a", "c")):
        send(30 * hour, "funds_transferred", sender, HOME, amount=1500, source_account=f"ACC-{sender}", destination_account="MULE")
    assert of("account", "mule").sources["NEW_SENDER"]["count"] == 3


def test_an_address_used_by_many_people_collects_no_risk(send, of):
    for i in range(5):
        send(0, "login_success", f"staff{i}")
    for i in range(20):
        send(0.1 + i / 10, "login_failed", f"staff{i % 5}")
    assert of("ip", A) is None


def test_unusable_metadata_is_harmless(send):
    for metadata in ({}, {"amount": 7000, "source_account": 5, "destination_account": ["x"]}, {"amount": 2000, "destination_account": ""}):
        send(0, "funds_transferred", None, "unknown", **metadata)


# ---- alerts, escalation, quarantine
def test_one_event_never_blocks_an_address(db, send, of):
    assert len(send(0, resource=INJECTION)) == 2  # two rules, still one event
    assert of("ip", A).alert_events == 1 and db.query(BlockedIP).count() == 0


def test_repeated_attacks_escalate_and_block(db, send, of):
    for i in range(6):
        send(i / 60, resource=INJECTION)
    (incident,) = db.query(Incident).all()
    assert incident.severity == "CRITICAL" and db.query(AuditLog).filter_by(action="INCIDENT_ESCALATED").count() <= 1
    assert db.query(BlockedIP).one().ip_address == A and A in IPSFirewallCache._blocked_ips
    assert "was blocked" in db.query(IncidentNote).first().note  # I11: the note used to fail


def test_weak_signals_alone_never_block(db, send, of):
    for i in range(60):
        send(i, "login_failed", f"u{i % 3}")
    assert of("ip", A).level == "QUARANTINE" and of("ip", A).alert_events == 0 and db.query(BlockedIP).count() == 0


def test_allow_list_is_never_blocked(db, send, monkeypatch):
    monkeypatch.setattr(settings, "QUARANTINE_ALLOW_LIST", ["198.51.100.0/24"])
    for i in range(6):
        send(i / 60, resource=INJECTION)
    assert db.query(BlockedIP).count() == 0 and db.query(Incident).count() == 1
    with pytest.raises(ValueError):
        IPSService.quarantine_ip(A, "by hand", db=db)
    assert is_protected("::ffff:198.51.100.7") and not is_protected("203.0.113.1") and not is_protected("unknown")


@pytest.mark.parametrize("days", [0, 4])  # all on one day, or spread over weeks, which the 24-hour check does not see
def test_a_shared_address_is_never_blocked(db, send, days):
    for i in range(5):
        send(24 * days * (i - 5), "login_success", f"staff{i}")
    for i in range(6):
        send(0.1 + i / 60, resource=INJECTION)
    assert db.query(BlockedIP).count() == 0


@pytest.mark.parametrize("days", [0, 4])
def test_an_address_of_many_active_customers_is_never_blocked(db, send, days):
    """G41: they logged in before BankShield saw the first event, so only their other requests show that they are there."""
    for i in range(5):
        send(24 * days * (i - 5), "web_request" if i % 2 else "funds_transferred", f"cust{i}", amount=10)
    for i in range(6):
        send(0.1 + i / 60, resource=INJECTION)
    assert db.query(BlockedIP).count() == 0


@pytest.mark.parametrize("event_type", ["login_failed", "password_reset_requested", "password_reset_failed", "password_changed"])
def test_typed_names_do_not_protect_an_attacker(db, send, event_type):
    for i in range(8):
        send(i / 60, event_type, f"cust{i}")
    for i in range(6):
        send(1 + i / 60, resource=INJECTION)
    assert db.query(BlockedIP).one().ip_address == A


def test_four_customers_do_not_protect_an_attacker(db, send):
    for i in range(12):
        send(i / 60, user=f"cust{i % 4}")
    for i in range(6):
        send(1 + i / 60, resource=INJECTION)
    assert db.query(BlockedIP).one().ip_address == A


def test_senders_to_a_mule_are_not_blamed(send, of):
    for i in range(6):
        fired = send(i / 10, "funds_transferred", f"payer{i}", f"192.0.2.{i + 1}", amount=3000, source_account=f"ACC-{i}", destination_account="MULE")
    assert fired == ["MULE_FAN_IN_SUSPECTED"]
    assert of("account", "mule").alert_events > 0 and of("user", "payer5") is None and of("ip", "192.0.2.6") is None


def test_chain_context_comes_from_other_entities(send, of):
    send(0, user_agent="gobuster/3.5")
    send(0.1, "funds_transferred", "victim", A, amount=20000, source_account="ACC-1", destination_account="ACC-2")
    assert of("user", "victim").chain == ACTIVE.chain and of("ip", A).chain == 0


# ---- robustness
def test_a_fault_never_loses_the_alert(db, send, monkeypatch):
    monkeypatch.setattr(risk, "alert_items", lambda *a: 1 / 0)
    assert "COMMAND_INJECTION_EXPLOIT" in send(0, resource=INJECTION)
    assert db.query(Incident).count() == 1 and db.query(RiskContribution).count() == 0


def test_the_same_event_counts_once(db, send, of):
    send(0, "login_failed", "x")
    before = of("ip", A).score
    risk.assess(db.query(SecurityEvent).one(), [], db)
    assert of("ip", A).score == before


def test_current_view_fades_and_explains(send, of):
    send(0, "login_failed", "x")
    view = risk.current(of("ip", A), START + timedelta(hours=ACTIVE.half_life_hours))
    assert view["score"] == 5 and view["sources"][0]["rule_name"] == "LOGIN_FAILURE" and view["level"] == "NONE"


def test_ranking_matches_the_faded_score(send, of):
    send(0, "login_failed", "old", A)
    send(0, "login_failed", "old", A)
    send(5 * ACTIVE.half_life_hours, "login_failed", "new", B)
    assert of("ip", B).rank > of("ip", A).rank
