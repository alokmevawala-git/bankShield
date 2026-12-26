from fastapi.testclient import TestClient
from app.main import app

from tests.conftest import INGEST_HEADERS

client = TestClient(app)

def get_auth_token(username="analyst", password="AnalystPass123!"):
    res = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return res.json()["access_token"]

def test_ingest_security_event():
    payload = {
        "source": "web",
        "event_type": "login_failed",
        "username": "test_victim",
        "source_ip": "192.168.1.100",
        "resource": "/api/v1/auth/login",
        "severity": "medium",
        "metadata": {"reason": "bad_password"}
    }
    response = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "ingested"
    assert "event_id" in data

def test_query_security_events_requires_auth():
    # Anonymous request should be rejected
    response = client.get("/api/v1/events")
    assert response.status_code == 401

def test_query_security_events_authenticated():
    token = get_auth_token("analyst")
    response = client.get(
        "/api/v1/events?limit=5",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    events = response.json()
    assert isinstance(events, list)

def test_events_stats_summary():
    token = get_auth_token("analyst")
    response = client.get(
        "/api/v1/events/stats/summary?window_minutes=60",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    stats = response.json()
    assert "total_events" in stats
    assert "severity_breakdown" in stats
    assert "top_event_types" in stats

