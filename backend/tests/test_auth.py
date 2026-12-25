from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_login_success():
    """Verify valid analyst login returns JWT and correct role."""
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "AnalystPass123!"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["role"] == "analyst"
    assert data["username"] == "analyst"
    assert data["token_type"] == "bearer"

def test_login_invalid_password():
    """Verify invalid password returns 401 without detail leakage."""
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "WrongPassword!"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect username or password"

def test_login_nonexistent_user_anti_enumeration():
    """Verify non-existent user returns exact same 401 message as wrong password."""
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "ghost_user_999", "password": "AnyPassword!"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect username or password"

def test_get_current_user_profile():
    """Verify /auth/me returns authenticated user details when token provided."""
    login_res = client.post(
        "/api/v1/auth/login",
        json={"username": "manager", "password": "ManagerPass123!"}
    )
    token = login_res.json()["access_token"]

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    user_data = response.json()
    assert user_data["username"] == "manager"
    assert user_data["role"] == "manager"
    assert user_data["email"] == "manager@bankshield.local"

