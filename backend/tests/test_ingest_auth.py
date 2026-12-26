from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.core.middleware import IPSFirewallCache
from app.main import app
from tests.conftest import INGEST_HEADERS, session

client = TestClient(app, client=("127.0.0.1", 50000))  # a trusted proxy, so X-Forwarded-For counts
BLOCKLIST = "/api/v1/ips/blocklist"
EVENT = {"source": "web", "event_type": "web_request", "source_ip": "192.0.2.50", "resource": "/ingest-auth-test"}


def _login():
    return session("analyst")


def _stored():
    return len([e for e in client.get("/api/v1/events?source_ip=192.0.2.50&limit=500", headers=_login()).json()])


def test_only_the_service_token_can_send_events():
    before = _stored()
    token = INGEST_HEADERS["Authorization"].removeprefix("Bearer ")
    refused = [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer "}, {"Authorization": token},
               {"Authorization": f"Basic {token}"}, {"Authorization": f"Bearer {token[:-1]}"},
               {"Authorization": "Bearer wr\u00f6ng".encode("latin-1")}, _login()]  # an analyst session is not a sender
    for headers in refused:
        r = client.post("/api/v1/events", json=EVENT, headers=headers)
        assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer", headers
    assert client.post("/api/v1/events", json={}, headers={}).status_code == 401  # refused before the body is checked
    assert _stored() == before
    assert client.post("/api/v1/events", json=EVENT, headers=INGEST_HEADERS).status_code == 201
    assert _stored() == before + 1


def test_the_service_token_cannot_read_anything():
    for path in ("events", "incidents", "detections", "events/stats/summary"):
        assert client.get(f"/api/v1/{path}", headers=INGEST_HEADERS).status_code == 401, path


def test_the_service_token_opens_only_two_requests():
    """Every request of the server, also those that are added later."""
    opened = set()
    for path, methods in app.openapi()["paths"].items():
        for method in methods:
            url = path.replace("{", "").replace("}", "")
            as_stranger, with_token = (client.request(method, url, headers=h).status_code for h in ({}, INGEST_HEADERS))
            if with_token != as_stranger:
                opened.add((method.upper(), path))
    assert opened == {("POST", "/api/v1/events"), ("GET", BLOCKLIST)}


@pytest.fixture
def blocks(monkeypatch):
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", {"192.0.2.51", "192.0.2.52", "192.0.2.53"})
    monkeypatch.setattr(IPSFirewallCache, "_expires", {"192.0.2.52": now + timedelta(hours=1), "192.0.2.53": now - timedelta(seconds=1)})
    return now


def test_the_block_list_holds_only_active_addresses_and_their_end(blocks):
    r = client.get(BLOCKLIST, headers=INGEST_HEADERS)
    assert r.status_code == 200
    forever, limited = r.json()
    assert forever == {"ip_address": "192.0.2.51", "expires_at": None}
    assert set(limited) == {"ip_address", "expires_at"} and limited["ip_address"] == "192.0.2.52"
    assert datetime.fromisoformat(limited["expires_at"]) == blocks + timedelta(hours=1)


def test_only_the_service_token_can_fetch_the_block_list(blocks, monkeypatch):
    for headers in ({}, {"Authorization": "Bearer wrong"}, _login(), session("administrator")):
        assert client.get(BLOCKLIST, headers=headers).status_code == 401, headers
    monkeypatch.setattr(settings, "INGEST_TOKEN", "")
    for headers in ({}, {"Authorization": "Bearer "}, INGEST_HEADERS):
        assert client.get(BLOCKLIST, headers=headers).status_code == 401


def test_a_blocked_bank_still_gets_the_block_list(blocks):
    blocked = {"X-Forwarded-For": "192.0.2.51"}
    assert client.get(BLOCKLIST, headers={**blocked, **INGEST_HEADERS}).status_code == 200
    for headers in ({}, {"Authorization": "Bearer wrong"}, _login()):
        assert client.get(BLOCKLIST, headers={**blocked, **headers}).status_code == 403
    for method, path in (("POST", BLOCKLIST), ("GET", BLOCKLIST + "/"), ("GET", "/api/v1/ips/blocked")):
        assert client.request(method, path, headers={**blocked, **INGEST_HEADERS}).status_code == 403


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer "}, INGEST_HEADERS])
def test_without_a_configured_token_nothing_is_accepted(monkeypatch, headers):
    monkeypatch.setattr(settings, "INGEST_TOKEN", "")
    assert client.post("/api/v1/events", json=EVENT, headers=headers).status_code == 401


def test_short_tokens_are_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, INGEST_TOKEN="short")
    assert Settings(_env_file=None, INGEST_TOKEN="").INGEST_TOKEN == ""


def test_quarantine_lets_only_authenticated_events_through(monkeypatch):
    ip = "192.0.2.51"
    monkeypatch.setattr(IPSFirewallCache, "sync_cache", classmethod(lambda cls, force=False: None))
    monkeypatch.setattr(IPSFirewallCache, "_blocked_ips", {ip})
    blocked = {"X-Forwarded-For": ip}
    session = _login()
    assert client.post("/api/v1/events", json=EVENT, headers={**blocked, **INGEST_HEADERS}).status_code == 201
    for headers in ({}, {"Authorization": "Bearer wrong"}, session):
        assert client.post("/api/v1/events", json=EVENT, headers={**blocked, **headers}).status_code == 403
    # The token opens nothing else
    assert client.get("/api/v1/events", headers={**blocked, **INGEST_HEADERS}).status_code == 403
    assert client.post("/api/v1/events/", json=EVENT, headers={**blocked, **INGEST_HEADERS}).status_code == 403
    assert client.post("/api/v1/auth/login", json={"username": "analyst", "password": "x"}, headers={**blocked, **INGEST_HEADERS}).status_code == 403
    monkeypatch.setattr(settings, "INGEST_TOKEN", "")
    assert client.post("/api/v1/events", json=EVENT, headers={**blocked, "Authorization": "Bearer "}).status_code == 403
