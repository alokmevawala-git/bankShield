import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.core.middleware import IPSFirewallCache
from app.main import app
from tests.conftest import INGEST_HEADERS

client = TestClient(app, client=("127.0.0.1", 50000))  # a trusted proxy, so X-Forwarded-For counts
EVENT = {"source": "web", "event_type": "web_request", "source_ip": "192.0.2.50", "resource": "/ingest-auth-test"}


def _login():
    r = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "AnalystPass123!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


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
