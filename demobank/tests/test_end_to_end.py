"""Real bank requests -> real event sender -> BankShield's real endpoint and rules. In-memory databases, no ports."""
import json
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from demobank.blocklist import BlockList
from demobank.events import EventSender

API = "/api/v1"
ATTACKER = "198.51.100.7"
BANK_HOST = "192.0.2.10"
TOKEN = "end-to-end-test-token-0123456789abcdef"


@pytest.fixture
def bankshield(monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
    from app.core.config import settings
    from app.core.database import Base, get_db
    from app.core.middleware import IPSFirewallCache
    from app.main import app
    from app.models.detection import Detection

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    make_db = sessionmaker(bind=engine, autoflush=False)

    def db():
        with make_db() as s:
            yield s
    monkeypatch.setitem(app.dependency_overrides, get_db, db)
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))  # never touch PostgreSQL
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", set())
    monkeypatch.setattr(IPSFirewallCache, "_expires", {})
    monkeypatch.setattr(settings, "INGEST_TOKEN", TOKEN)
    server = TestClient(app, client=(BANK_HOST, 5000))

    def forward(request):
        if request.method == "GET":
            r = server.get(request.url.path, headers={k: v for k, v in request.headers.items() if k == "authorization"})
            return httpx.Response(r.status_code, text=r.text)
        r = server.post(f"{API}/events", json=json.loads(request.content),
                        headers={k: v for k, v in request.headers.items() if k == "authorization"})
        return httpx.Response(r.status_code, text=r.text)

    def rules():
        with make_db() as s:
            return [d.rule_name for d in s.query(Detection).order_by(Detection.id)]
    return httpx.MockTransport(forward), rules


def _attack(make, transport, ip, token=TOKEN):
    """A C1-style account takeover against the running bank."""
    app = make().app
    app.state.sender = sender = EventSender("http://127.0.0.1:1/events", token, transport=transport)
    with TestClient(app, client=(ip, 5000)) as c:
        c.get("/.env", headers={"User-Agent": "gobuster/3.5"})
        for i in range(6):
            c.post(f"{API}/auth/login", json={"username": "cust001", "password": f"guess{i}"})
        r = c.post(f"{API}/auth/login", json={"username": "cust001", "password": "password123"})
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        c.get(f"{API}/admin/users")
        c.get(f"{API}/statements/search", params={"q": "' OR 1=1--"})
    return sender.stats()  # leaving the block stops the sender after the queue is empty


def test_live_attack_is_detected(make, bankshield):
    transport, rules = bankshield
    assert _attack(make, transport, ATTACKER) == {"sent": 10, "failed": 0, "dropped": 0, "waiting": 0}
    assert set(rules()) - {"ACCUMULATED_RISK"} == {"NETWORK_RECON_SCANNER", "BRUTE_FORCE_SUSPECTED", "PRIVILEGED_ACCESS_ABUSE", "SQL_INJECTION_INDICATOR"}


def test_attack_from_the_banks_own_address_does_not_cut_off_the_events(make, bankshield):
    """I15: BankShield quarantines the bank's address too, but keeps accepting its authenticated events."""
    from app.core.middleware import IPSFirewallCache
    transport, rules = bankshield
    assert _attack(make, transport, BANK_HOST)["sent"] == 10
    assert IPSFirewallCache.is_blocked(BANK_HOST)
    assert rules()[-1] == "SQL_INJECTION_INDICATOR"  # the last step, after the quarantine


@pytest.mark.parametrize("token", ["", "wrong-token"])
def test_without_the_right_token_bankshield_accepts_nothing(make, bankshield, token):
    transport, rules = bankshield
    assert _attack(make, transport, ATTACKER, token)["failed"] == 10
    assert rules() == []


CUSTOMER = "198.51.100.20"
INJECTION = {"params": {"q": "x; cat /etc/passwd"}}


def _wait(condition, seconds=10):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def _two_attacks(make, transport, on, attacker=ATTACKER):
    """A bank whose attacker has caused two alerts that BankShield has worked off. Returns the bank as each of them sees it."""
    app = make(BLOCKLIST=on).app
    app.state.sender = sender = EventSender("http://127.0.0.1:1/api/v1/events", TOKEN, transport=transport)
    if on:
        app.state.blocklist = BlockList(app.state.settings.blocklist_url, TOKEN, every_s=0.02, transport=transport)
    clients = [TestClient(app, client=(ip, 5000)) for ip in (attacker, CUSTOMER)]
    return app, sender, clients


def _statuses(app, sender, clients):
    bad, good = clients
    with bad:  # starts the threads of the bank
        assert [bad.get(f"{API}/statements/search", **INJECTION).status_code for _ in range(2)] == [401, 401]
        _wait(lambda: sender.stats()["waiting"] == 0)
        if app.state.blocklist:
            _wait(lambda: app.state.blocklist.stats()["blocked"])
        login = {"json": {"username": "cust001", "password": "password123"}}
        seen = (bad.post(f"{API}/auth/login", **login).status_code, good.post(f"{API}/auth/login", **login).status_code)
        _wait(lambda: sender.stats()["waiting"] == 0)
    return seen


def test_a_blocked_attacker_is_refused_by_the_bank_and_customers_are_not(make, bankshield):
    from app.core.middleware import IPSFirewallCache
    transport, rules = bankshield
    app, sender, clients = _two_attacks(make, transport, on=True)
    assert _statuses(app, sender, clients) == (403, 200)
    assert set(IPSFirewallCache.active()) == {ATTACKER}
    assert sender.stats() == {"sent": 4, "failed": 0, "dropped": 0, "waiting": 0}  # the refused request was reported too


def test_with_the_switch_off_the_blocked_attacker_goes_on(make, bankshield):
    from app.core.middleware import IPSFirewallCache
    transport, rules = bankshield
    app, sender, clients = _two_attacks(make, transport, on=False)
    assert _statuses(app, sender, clients) == (200, 200)
    assert set(IPSFirewallCache.active()) == {ATTACKER}


def test_the_bank_gets_the_list_although_its_own_address_is_blocked(make, bankshield):
    transport, rules = bankshield
    app, sender, clients = _two_attacks(make, transport, on=True, attacker=BANK_HOST)
    assert _statuses(app, sender, clients) == (403, 200)


def test_a_customer_who_goes_on_trying_while_blocked_gets_no_new_alerts(make, bankshield):
    """Otherwise a wrong block (G41) would renew itself."""
    from app.core.middleware import IPSFirewallCache
    transport, rules = bankshield
    IPSFirewallCache.add(CUSTOMER)
    app, sender, (_, customer) = _two_attacks(make, transport, on=True)
    with customer:
        _wait(lambda: app.state.blocklist.stats()["blocked"])
        for _ in range(8):
            assert customer.post(f"{API}/auth/login", json={"username": "cust001", "password": "wrong"}).status_code == 403
            assert customer.get(f"{API}/admin/users").status_code == 403
        _wait(lambda: sender.stats()["waiting"] == 0)
    assert sender.sent == 16 and rules() == []
