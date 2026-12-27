"""The machine as an entity (G69): an option for alerts of network tools, off by default."""
from dataclasses import replace

import pytest

from app.core.config import Settings, settings
from app.correlation import config
from tests.test_correlation import A, ADMIN, B, HOUR, SQLI, alert, db, incident, open_incidents  # noqa: F401  fixtures

WEB, FILES = "10.0.0.5", "10.0.0.6"


@pytest.fixture(params=[1, 2])
def version(request, monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_VERSION", request.param)
    return request.param


@pytest.fixture
def machines(version, monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_MACHINES", True)


def use(monkeypatch, **changes):
    chosen = config.chosen
    monkeypatch.setattr(config, "chosen", lambda *a: replace(chosen(*a), **changes))


def together(incident, *ids):  # noqa: F811
    return len({incident(i).id for i in ids}) == 1


def test_off_by_default_and_the_versions_did_not_change(version, alert, incident):  # noqa: F811
    assert Settings.model_fields["CORRELATION_MACHINES"].default is False
    assert config.chosen(version, False) is config.VERSIONS[version]
    assert not any(c.machines for c in config.VERSIONS.values())
    assert not together(incident, alert(0, SQLI, ip=A, host=WEB), alert(5, ADMIN, ip=B, host=WEB))


def test_alerts_of_one_machine_belong_together(machines, alert, incident):  # noqa: F811
    first, second, other = alert(0, SQLI, ip=A, host=WEB), alert(5, ADMIN, ip=B, host=WEB.upper()), alert(6, SQLI, ip="203.0.113.9", host=FILES)
    assert together(incident, first, second) and not together(incident, first, other)


def test_shorter_window_only_for_alerts_with_a_machine(machines, alert, incident):  # noqa: F811
    first, late = alert(0, SQLI, ip=A, host=WEB), alert(3 * HOUR, ADMIN, ip=A, host=WEB)
    bank, bank_late = alert(0, SQLI, ip=B), alert(3 * HOUR, ADMIN, ip=B)
    assert not together(incident, first, late) and together(incident, bank, bank_late)


def test_the_address_still_links_different_machines(machines, alert, incident):  # noqa: F811
    assert together(incident, alert(0, SQLI, ip=A, host=FILES), alert(5, SQLI, ip=A, host=WEB))


def test_routine_alerts_link_only_to_their_own_kind(machines, alert, incident, monkeypatch):  # noqa: F811
    use(monkeypatch, routine_alerts=3)
    noise = [alert(i, SQLI, user="robot", ip=B, host=WEB) for i in range(5)]
    attack = alert(6, ADMIN, ip=A, host=WEB)
    assert together(incident, *noise[:3], attack)  # not yet routine
    assert together(incident, *noise[3:]) and not together(incident, noise[3], attack)
    assert together(incident, attack, alert(7, ADMIN, ip=A, host=WEB))  # version 1 allows no scan after this


def test_an_alert_is_no_longer_routine_after_a_quiet_day(machines, alert, incident, monkeypatch):  # noqa: F811
    use(monkeypatch, routine_alerts=2)
    for i in range(3):
        alert(i, SQLI, ip=B, host=WEB)
    assert together(incident, alert(25 * HOUR, SQLI, ip=B, host=WEB), alert(25 * HOUR + 1, ADMIN, ip=A, host=WEB))
