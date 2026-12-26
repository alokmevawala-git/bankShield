"""A live C1 attack on the demo bank, whose events flow through the real sender into BankShield's real endpoint and
rules. In-memory databases, no ports. This is the realism check behind the step 2b.8 live-vs-event comparison."""
import json
import random
import sys
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from attacks import campaigns
from attacks.client import AttackClient
from demobank.config import Settings
from demobank.events import EventSender
from demobank.main import create_app
from demobank.seed import seed, write_files

TOKEN = "attacks-e2e-token-0123456789abcdef"
ATTACKER = "198.51.100.21"


@pytest.fixture
def wired(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
    from app.core.config import settings
    from app.core.database import Base, get_db
    from app.core.middleware import IPSFirewallCache
    from app.main import app as shield
    from app.models.detection import Detection

    se = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(se)
    mk = sessionmaker(bind=se, autoflush=False)

    def db():
        with mk() as s:
            yield s
    monkeypatch.setitem(shield.dependency_overrides, get_db, db)
    monkeypatch.setattr(settings, "INGEST_TOKEN", TOKEN)
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", set())
    shield_client = TestClient(shield, client=("10.0.0.9", 5000))

    def forward(request):
        r = shield_client.post("/api/v1/events", json=json.loads(request.content),
                               headers={"authorization": request.headers.get("authorization", "")})
        return httpx.Response(r.status_code, text=r.text)

    be = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    seed(be)
    write_files(be, tmp_path / "files")
    bank = create_app(Settings(_env_file=None, FILES_DIR=tmp_path / "files"), be)
    sender = EventSender("http://127.0.0.1:1/events", TOKEN, transport=httpx.MockTransport(forward))
    bank.state.sender = sender
    sender.start()

    def rules():
        with mk() as s:
            return [d.rule_name for d in s.query(Detection).order_by(Detection.id)]
    try:
        yield bank, sender, rules
    finally:
        sender.stop()


def test_c1_live_attack_raises_multiple_rules(wired):
    bank, sender, rules = wired
    factory = lambda base, ip: TestClient(bank, base_url=base, client=(ip or ATTACKER, 40000))  # noqa: E731
    with AttackClient("http://127.0.0.1:8100", [ATTACKER], client_factory=factory) as c:
        campaigns.run_c1(c, random.Random(1))
    sender.stop()  # flush the queue before reading detections
    got = set(rules())
    assert {"NETWORK_RECON_SCANNER", "BRUTE_FORCE_SUSPECTED", "PRIVILEGED_ACCESS_ABUSE"} <= got, got
