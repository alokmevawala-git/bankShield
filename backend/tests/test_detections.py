from fastapi.testclient import TestClient
from app.main import app

from tests.conftest import INGEST_HEADERS, session

client = TestClient(app)

def get_auth_token():
    return session("analyst")["Authorization"].removeprefix("Bearer ")

def test_sql_injection_detection_rule():
    payload = {
        "source": "web",
        "event_type": "web_request",
        "username": "attacker",
        "source_ip": "198.51.100.42",
        "resource": "/api/v1/accounts?search=' OR '1'='1",
        "severity": "high",
        "metadata": {"param": "' OR '1'='1"}
    }
    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201
    assert res.json()["detections_triggered"] >= 1

    token = get_auth_token()
    detections = client.get("/api/v1/detections?rule_name=SQL_INJECTION_INDICATOR", headers={"Authorization": f"Bearer {token}"}).json()
    assert len(detections) >= 1
    assert detections[0]["severity"] == "high"
    assert detections[0]["confidence_score"] == 0.90
    assert (detections[0]["tactic"], detections[0]["technique"]) == ("initial-access", "T1190")
    one = client.get(f"/api/v1/detections/{detections[0]['id']}", headers={"Authorization": f"Bearer {token}"}).json()
    assert one == detections[0]

def test_brute_force_detection_rule():
    target_user = "brute_force_victim"
    for i in range(5):
        payload = {
            "source": "web",
            "event_type": "login_failed",
            "username": target_user,
            "source_ip": "203.0.113.19",
            "resource": "/api/v1/auth/login",
            "severity": "medium",
            "metadata": {"attempt": i + 1}
        }
        res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
        assert res.status_code == 201

    token = get_auth_token()
    detections = client.get("/api/v1/detections?rule_name=BRUTE_FORCE_SUSPECTED", headers={"Authorization": f"Bearer {token}"}).json()
    assert len(detections) >= 1
    assert detections[0]["confidence_score"] == 0.95

def test_privilege_abuse_detection_rule():
    payload = {
        "source": "api",
        "event_type": "unauthorized_access_attempt",
        "username": "rogue_customer",
        "source_ip": "10.0.0.55",
        "resource": "/api/v1/admin/users/roles",
        "severity": "high",
        "metadata": {"attempted_action": "promote_to_admin"}
    }
    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201

    token = get_auth_token()
    detections = client.get("/api/v1/detections?rule_name=PRIVILEGED_ACCESS_ABUSE", headers={"Authorization": f"Bearer {token}"}).json()
    assert len(detections) >= 1
    assert detections[0]["severity"] == "critical"

def test_transaction_anomaly_detection_rule():
    payload = {
        "source": "api",
        "event_type": "funds_transferred",
        "username": "customer_1",
        "source_ip": "192.168.1.50",
        "resource": "/api/v1/banking/transfer",
        "severity": "info",
        "metadata": {"amount": 25000.00, "source_account": "ACCT-001"}
    }
    res = client.post("/api/v1/events", json=payload, headers=INGEST_HEADERS)
    assert res.status_code == 201

    token = get_auth_token()
    detections = client.get("/api/v1/detections?rule_name=TRANSACTION_ANOMALY_HIGH_VALUE", headers={"Authorization": f"Bearer {token}"}).json()
    assert len(detections) >= 1

def test_resolve_detection():
    res = client.post("/api/v1/events", headers=INGEST_HEADERS, json={
        "source": "web", "event_type": "web_request", "source_ip": "198.51.100.43", "resource": "/api/v1/accounts?search=' OR '1'='1"})
    assert res.json()["detections_triggered"] >= 1
    token = get_auth_token()
    detections = client.get("/api/v1/detections?limit=1", headers={"Authorization": f"Bearer {token}"}).json()
    assert len(detections) >= 1
    det_id = detections[0]["id"]

    patch_res = client.patch(f"/api/v1/detections/{det_id}/resolve", headers={"Authorization": f"Bearer {token}"})
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "success"

