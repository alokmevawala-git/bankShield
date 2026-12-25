from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def get_token(username, password):
    res = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return res.json()["access_token"]

def test_audit_rbac_restriction():
    analyst_token = get_token("analyst", "AnalystPass123!")
    res_analyst = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_analyst.status_code == 403

    manager_token = get_token("manager", "ManagerPass123!")
    res_manager = client.get("/api/v1/audit", headers={"Authorization": f"Bearer {manager_token}"})
    assert res_manager.status_code == 200
    logs = res_manager.json()
    assert isinstance(logs, list)

def test_zero_credential_audit_sanitization():
    # Attempt login with secret password
    raw_secret = "LeakedP@ssw0rd999!"
    client.post("/api/v1/auth/login", json={"username": "demo_user", "password": raw_secret})

    manager_token = get_token("manager", "ManagerPass123!")
    res = client.get("/api/v1/audit?action=AUTH_LOGIN&limit=10", headers={"Authorization": f"Bearer {manager_token}"})
    assert res.status_code == 200
    logs = res.json()

    for entry in logs:
        details_str = str(entry.get("details", ""))
        assert raw_secret not in details_str

def test_grc_compliance_matrix():
    analyst_token = get_token("analyst", "AnalystPass123!")
    headers = {"Authorization": f"Bearer {analyst_token}"}

    controls = client.get("/api/v1/grc/controls", headers=headers).json()
    assert len(controls) >= 5

    matrix = client.get("/api/v1/grc/matrix", headers=headers).json()
    assert len(matrix) >= 5
    assert any(item["control_id"] == "PR.AC-1" for item in matrix)

