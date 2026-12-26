"""Real bank requests -> real event sender -> BankShield's real endpoint and rules. In-memory databases, no ports."""
import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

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
    monkeypatch.setattr(settings, "INGEST_TOKEN", TOKEN)
    server = TestClient(app, client=(BANK_HOST, 5000))

    def forward(request):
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
