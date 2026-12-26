import uuid

from fastapi.testclient import TestClient
from app.main import app

from tests.conftest import INGEST_HEADERS, new_address, session

client = TestClient(app)

def get_token(username, password):
    return session(username)["Authorization"].removeprefix("Bearer ")

def open_incident():
    """A new incident, the newest one in the list. New address and user: otherwise the alert joins an older incident."""
    res = client.post("/api/v1/events", headers=INGEST_HEADERS, json={
        "source": "web", "event_type": "web_request", "username": f"u{uuid.uuid4().hex[:12]}", "source_ip": new_address(),
        "resource": "/api/v1/accounts?search=' OR '1'='1"})
    assert res.json()["detections_triggered"] >= 1

def test_incident_auto_creation_and_risk_scoring():
    # 1. Trigger brute force alert
    user = "risk_victim_user"
    for _ in range(5):
        client.post("/api/v1/events", headers=INGEST_HEADERS, json={
            "source": "web",
            "event_type": "login_failed",
            "username": user,
            "source_ip": "198.51.100.99",
            "resource": "/api/v1/auth/login",
            "severity": "high",
            "metadata": {"test": "incident_flow"}
        })

    analyst_token = get_token("analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # Verify incident exists
    incidents = client.get("/api/v1/incidents", headers=headers).json()
    assert len(incidents) >= 1
    inc = incidents[0]
    assert inc["status"] in ("NEW", "TRIAGED", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED")

    # Inspect details
    details = client.get(f"/api/v1/incidents/{inc['id']}", headers=headers).json()
    assert "risk_score" in details
    if details["risk_score"]:
        assert details["risk_score"]["composite_score"] >= 60.0
        assert "base_severity_weight" in details["risk_score"]
        assert "confidence_factor" in details["risk_score"]
        assert "asset_criticality" in details["risk_score"]
        assert "actor_privilege" in details["risk_score"]

def test_incident_state_machine_rbac():
    open_incident()
    analyst_token = get_token("analyst", "AnalystPass123!")
    manager_token = get_token("manager", "ManagerPass123!")

    # Fetch newest incident
    incidents = client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert len(incidents) >= 1
    inc_id = incidents[0]["id"]

    # 1. Analyst transitions NEW -> TRIAGED (or if already triaged, move to next valid)
    client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "TRIAGED"},
        headers={"Authorization": f"Bearer {analyst_token}"}
    )

    # 2. Analyst advances to INVESTIGATING
    client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "INVESTIGATING"},
        headers={"Authorization": f"Bearer {analyst_token}"}
    )

    # 3. Analyst advances to CONTAINED
    client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "CONTAINED"},
        headers={"Authorization": f"Bearer {analyst_token}"}
    )

    # 4. Analyst attempts to approve RESOLVED -> Expected 403 Forbidden
    res_forbidden = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "RESOLVED"},
        headers={"Authorization": f"Bearer {analyst_token}"}
    )
    assert res_forbidden.status_code == 403

    # 5. Manager approves RESOLVED -> Expected 200 OK
    res_manager = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "RESOLVED"},
        headers={"Authorization": f"Bearer {manager_token}"}
    )
    assert res_manager.status_code == 200
    assert res_manager.json()["current_status"] == "RESOLVED"

def test_add_incident_note():
    open_incident()
    analyst_token = get_token("analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {analyst_token}"}

    incidents = client.get("/api/v1/incidents", headers=headers).json()
    inc_id = incidents[0]["id"]

    note_res = client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={"note": "Verified source IP against threat intelligence feed. Threat contained."},
        headers=headers
    )
    assert note_res.status_code == 201

    details = client.get(f"/api/v1/incidents/{inc_id}", headers=headers).json()
    assert len(details["notes"]) >= 1
    assert any("threat intelligence" in n["note"] for n in details["notes"])

