"""Which address the IP firewall sees (G8): a client must not be able to choose it."""
import pytest
from starlette.requests import Request
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.middleware import IPSFirewallCache
from app.main import app

ATTACKER, FAKE = "203.0.113.60", "192.0.2.77"


def seen(peer, *forwarded, **other):
    headers = [(b"x-forwarded-for", f.encode()) for f in forwarded] + [(k.replace("_", "-").encode(), v.encode()) for k, v in other.items()]
    return IPSFirewallCache.get_client_ip(Request({"type": "http", "headers": headers, "client": (peer, 1) if peer else None}))


@pytest.mark.parametrize("peer, forwarded, expected", [
    (ATTACKER, [], ATTACKER),
    (ATTACKER, [FAKE], ATTACKER),                             # direct connection: the header is ignored
    ("127.0.0.1", [ATTACKER], ATTACKER),                      # the proxy reports the client
    ("127.0.0.1", [f"{FAKE}, {ATTACKER}"], ATTACKER),         # the client put a made-up address in front
    ("127.0.0.1", [FAKE, ATTACKER], ATTACKER),                # ... or sent a header of its own
    ("127.0.0.1", [f"{ATTACKER}, 127.0.0.1"], ATTACKER),      # two trusted proxies in a row
    ("127.0.0.1", [f"{FAKE}, not-an-address"], "127.0.0.1"),
    ("127.0.0.1", [""], "127.0.0.1"),
    (f"::ffff:{ATTACKER}", [], ATTACKER),
    (None, [FAKE], "unknown"),
])
def test_client_address(peer, forwarded, expected):
    assert seen(peer, *forwarded) == expected


def test_x_real_ip_is_ignored():
    assert seen("127.0.0.1", x_real_ip=FAKE) == "127.0.0.1"


def test_trusted_networks_are_configurable(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["10.0.0.0/8"])
    assert seen("10.1.2.3", ATTACKER) == ATTACKER
    assert seen("127.0.0.1", ATTACKER) == "127.0.0.1"


def test_a_blocked_address_cannot_get_past_the_firewall(monkeypatch):
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", set())
    IPSFirewallCache.add(ATTACKER)

    def status(peer, headers):
        return TestClient(app, client=(peer, 50000)).get("/api/v1/auth/me", headers=headers).status_code

    assert status(ATTACKER, {"X-Forwarded-For": FAKE}) == 403
    assert status(ATTACKER, {"X-Real-IP": FAKE}) == 403
    assert status(f"::ffff:{ATTACKER}", {}) == 403
    assert status("127.0.0.1", {"X-Forwarded-For": f"{FAKE}, {ATTACKER}"}) == 403
    assert status("127.0.0.1", {"X-Forwarded-For": FAKE}) == 401  # someone else is only asked to log in
    IPSFirewallCache.remove(f"::ffff:{ATTACKER}")
    assert status(ATTACKER, {}) == 401


def test_nobody_can_get_a_stranger_treated_as_blocked(monkeypatch):
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", {FAKE})
    assert TestClient(app, client=("198.51.100.5", 50000)).get("/api/v1/auth/me", headers={"X-Forwarded-For": FAKE}).status_code == 401
