"""Version 2 of the correlation rules, next to version 1 (P8.7). Every case runs with both, to show what changed."""
from datetime import timedelta

import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.correlation import config
from app.models.telemetry import SecurityEvent
from app.risk import engine as risk_engine, signals
from app.services.chain_service import build_chain
from tests.test_correlation import A, ADMIN, B, BRUTE, FRAUD, HOUR, SCAN, SPRAY, START, alert, db, incident, open_incidents  # noqa: F401  fixtures

HOME, MULE = "192.0.2.10", "192.0.2.77"
FAN_IN, BULK = "MULE_FAN_IN_SUSPECTED", "INSIDER_BULK_ACCESS"


@pytest.fixture(params=[1, 2])
def version(request, monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_VERSION", request.param)
    return request.param


@pytest.fixture
def seen(db):  # noqa: F811
    """seen(minute, user, ip) stores an event that raises no alert."""
    def add(minute, user, ip, event_type="login_success"):
        db.add(SecurityEvent(timestamp=START + timedelta(minutes=minute), source="web", source_ip=ip, username=user, event_type=event_type, resource="/login"))
        db.commit()
    return add


def pay(alert, minute, user, ip, source, destination, rule=FRAUD):  # noqa: F811
    return alert(minute, rule, user, ip, event_type="funds_transferred", source_account=source, destination_account=destination, amount=12000)


# ---- which version is used
def test_version_1_is_the_default_and_did_not_change():
    assert Settings.model_fields["CORRELATION_VERSION"].default == 1
    c = config.VERSIONS[1]
    assert (c.window_hours, c.weak_merge_entities, c.max_span_days, c.shared_ip_users, c.use_strength, c.use_tactic_order) == (72, 2, 30, 5, True, True)
    assert (c.split_owner, c.victims_apart, c.spray_overlap, c.follow_money) == (False, False, 0, False)


def test_an_unknown_version_is_refused():
    with pytest.raises(ValidationError):
        Settings(CORRELATION_VERSION=3)


def test_the_version_can_be_set_in_the_environment(monkeypatch):
    monkeypatch.setenv("CORRELATION_VERSION", "2")  # arrives as text
    assert Settings().CORRELATION_VERSION == 2


def test_risk_always_uses_version_1():
    assert risk_engine.CORRELATION is signals.CORRELATION is config.V1


# ---- owner and intruder
def test_owner_and_intruder_on_one_account(version, db, alert, incident, seen):  # noqa: F811
    seen(-60, "Clerk", HOME)
    owner, intruder = alert(0, BULK, "clerk", HOME), alert(5, BULK, "clerk", A)
    again = alert(9, ADMIN, "clerk", B)  # the intruder at another address
    assert (incident(owner).id == incident(intruder).id) == (version == 1)
    assert incident(intruder).id == incident(again).id
    if version == 2:
        assert [r["id"] for r in build_chain(incident(intruder), 200, db)["related_incidents"]] == [incident(owner).id]
        assert "clerk (other address)" in build_chain(incident(intruder), 200, db)["entities"]["identity"]


def test_a_failed_login_does_not_make_an_address_usual(version, alert, incident, seen):  # noqa: F811
    seen(-90, "victim", A, "login_failed")
    seen(-60, "victim", HOME)
    first, second = alert(0, ADMIN, "victim", A), alert(5, FRAUD, "victim", HOME)
    assert (incident(first).id == incident(second).id) == (version == 1)


def test_without_an_address_or_history_nothing_is_split(version, alert, incident):  # noqa: F811
    first, second = alert(0, ADMIN, "victim", "unknown"), alert(5, FRAUD, "victim", "unknown")
    assert incident(first).id == incident(second).id


# ---- people who pay a collecting account
def test_shared_payers_do_not_connect_two_collecting_accounts(version, alert, incident):  # noqa: F811
    ids = {to: [pay(alert, i + m, f"payer{i}", ip, f"P-{i}", to, FAN_IN) for i in range(4)] for to, m, ip in (("MULE", 0, A), ("SCHOOL", 30, B))}
    groups = {to: {incident(i).id for i in found} for to, found in ids.items()}
    assert all(len(g) == 1 for g in groups.values())
    assert (groups["MULE"] == groups["SCHOOL"]) == (version == 1)


# ---- one spray from many addresses
@pytest.mark.parametrize("shared", [1, 2])
def test_addresses_that_try_the_same_users(version, shared, alert, incident, seen):  # noqa: F811
    users = [f"u{i}" for i in range(shared)]
    for ip, own in ((A, "a"), (B, "b")):
        for user in users + [f"{own}{i}" for i in range(4)]:
            seen(-5, user.upper() if own == "b" else user, ip, "login_failed")
    first, second = alert(0, SPRAY, "a9", A), alert(1, SPRAY, "b9", B)
    assert (incident(first).id == incident(second).id) == (version == 2 and shared == 2)


# ---- the way of the money
def test_money_that_is_sent_on(version, db, alert, incident):  # noqa: F811
    theft, onward = pay(alert, 0, "victim", A, "ACC-1", "ACC-2"), pay(alert, 30, "mule", MULE, "acc-2", "ACC-3")
    assert (incident(theft).id == incident(onward).id) == (version == 2)
    if version == 2:
        assert "money" in build_chain(incident(theft), 200, db)["links"][0]["shared"]


def test_money_that_was_sent_before_any_arrived(version, alert, incident):  # noqa: F811
    onward, theft = pay(alert, 0, "mule", MULE, "ACC-2", "ACC-3"), pay(alert, 30, "victim", A, "ACC-1", "ACC-2")
    assert incident(theft).id != incident(onward).id


@pytest.mark.parametrize("reported", [False, True])
def test_a_shop_connects_nobody_unless_it_was_reported(version, reported, alert, incident):  # noqa: F811
    paid = [pay(alert, i, f"buyer{i}", f"192.0.2.{20 + i}", f"B-{i}", "SHOP") for i in range(5)]
    if reported:
        paid.append(pay(alert, 6, "buyer6", "192.0.2.40", "B-6", "SHOP", FAN_IN))
    supplier = pay(alert, 30, "shop", MULE, "SHOP", "SUPPLIER")
    assert (incident(supplier).id in {incident(i).id for i in paid}) == reported


def test_odd_metadata_does_not_stop_grouping(version, db, alert, incident):  # noqa: F811
    pay(alert, 0, "a", A, "ACC-1", "ACC-2")
    for source in (["ACC-2"], {"x": 1}, 5, "", None):
        assert incident(pay(alert, 5, "b", B, source, source))
    detection = pay(alert, 9, "c", MULE, "ACC-2", "ACC-3")
    assert incident(detection)


# ---- the order of the steps
def test_reversed_order(version, db, alert, incident):  # noqa: F811
    fraud, brute, scan = pay(alert, 0, "victim", A, "ACC-1", "ACC-2"), alert(20, BRUTE, "victim", A), alert(30, SCAN, "victim", A)
    assert (len({incident(i).id for i in (fraud, brute, scan)}) == 1) == (version == 2)
    if version == 2:  # the odd order is still marked
        assert any(not link["plausible"] for link in build_chain(incident(scan), 200, db)["links"])


def test_the_window_still_applies(version, alert, incident):  # noqa: F811
    theft, onward = pay(alert, 0, "victim", A, "ACC-1", "ACC-2"), pay(alert, 73 * HOUR, "mule", MULE, "ACC-2", "ACC-3")
    assert incident(theft).id != incident(onward).id
