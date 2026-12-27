"""Risk of a machine: an option for alerts of network tools, off by default (improvement/AIT_ADS_RISK.md)."""
import pytest

from app.core.config import settings
from app.correlation.entities import is_routine
from app.models.detection import Detection
from app.models.risk import EntityRisk
from app.models.telemetry import SecurityEvent
from app.risk.config import ACTIVE
from app.risk.engine import current
from app.risk.model import State, add
from tests.test_risk import A, B, INJECTION, START, db, firewall, send  # noqa: F401  fixtures

HOST = "10.0.0.5"
SQL = "/api/v1/x?q=1' OR '1'='1"


@pytest.fixture
def machines(monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_MACHINES", True)


def risk_of(db, kind="host", value=HOST):  # noqa: F811
    return db.query(EntityRisk).filter_by(kind=kind, value=value).first()


def test_off_by_default(send, db):  # noqa: F811
    assert send(0, resource=INJECTION, host=HOST)
    assert risk_of(db) is None and risk_of(db, "ip", A)


def test_different_rules_on_one_machine_add_up_from_any_address(machines, send, db):  # noqa: F811
    send(0, resource=INJECTION, host=HOST)
    first = risk_of(db).score
    send(1, resource=SQL, ip=B, host=HOST.upper())
    assert risk_of(db).score > 1.8 * first and len(risk_of(db).sources) == 2


def test_the_same_rule_again_does_not_add_up_on_a_machine_but_does_on_an_address(machines, send, db):  # noqa: F811
    send(0, resource=INJECTION, host=HOST)
    machine, address = risk_of(db).score, risk_of(db, "ip", A).score
    send(1, resource=INJECTION, host=HOST)
    assert risk_of(db).score == pytest.approx(machine, rel=0.01) and risk_of(db, "ip", A).score > 1.8 * address
    assert next(iter(risk_of(db).sources.values()))["count"] == 2


def test_routine_alerts_add_nothing(machines, send, db):  # noqa: F811
    for i in range(5):
        send(i, resource=INJECTION, ip=f"203.0.113.{i}", host=HOST)
    before = dict(risk_of(db).sources)
    send(5, resource=INJECTION, ip=B, host=HOST)  # the sixth within a day
    assert risk_of(db).sources == before and risk_of(db, "ip", B) is None
    send(6, resource=SQL, ip=B, host=HOST)
    assert len(risk_of(db).sources) == 2


def test_an_alert_does_not_count_itself_as_routine(machines, send, db):  # noqa: F811
    for i in range(2):
        send(i, resource=INJECTION, host=HOST)
    d = db.query(Detection).order_by(Detection.id.desc()).first()
    event = db.get(SecurityEvent, d.event_id)
    assert is_routine(d, event, HOST, 1, db) and not is_routine(d, event, HOST, 2, db)


def test_a_machine_is_never_blocked_and_the_score_can_be_read(machines, send, db):  # noqa: F811
    send(0, resource=INJECTION, host=HOST)
    send(1, resource=SQL, ip=B, host=HOST)
    from app.models.ips import BlockedIP
    assert risk_of(db).alert_events == 2 and not db.query(BlockedIP).filter_by(ip_address=HOST).count()
    assert current(risk_of(db), START)["kind"] == "host"


def test_repeats_add_up_unless_told_otherwise():
    first, second = State(), State()
    for state, more in ((first, {}), (second, {"repeats": False})):
        for _ in range(3):
            add(state, START, "R", None, 10, True, 0, ACTIVE, **more)
    assert (first.sources["R"]["points"], second.sources["R"]["points"]) == (30, 10)
