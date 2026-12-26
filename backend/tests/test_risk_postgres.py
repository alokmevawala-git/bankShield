"""Entity risk through the API on PostgreSQL: parallel events and access rights (P5)."""
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.main import app as api
from app.risk.config import ACTIVE
from app.risk.engine import refresh_ranks
from tests.conftest import INGEST_HEADERS

client = TestClient(api)


def _login(user, password):
    r = client.post("/api/v1/auth/login", json={"username": user, "password": password})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def analyst():
    return _login("analyst", "AnalystPass123!")


def test_parallel_events_lose_no_points(analyst):
    user = f"risk{uuid.uuid4().hex[:10]}"

    def send(_):
        body = {"source": "web", "event_type": "login_failed", "username": user, "source_ip": f"2001:db8:5::{uuid.uuid4().hex[:4]}", "resource": "/login"}
        return client.post("/api/v1/events", headers=INGEST_HEADERS, json=body).status_code
    with ThreadPoolExecutor(4) as pool:
        assert set(pool.map(send, range(4))) == {201}
    view = client.get(f"/api/v1/risk/entities/user/{user.upper()}", headers=analyst).json()
    assert view["score"] == 40 and len(view["contributions"]) == 4 and view["tactics"] == ["credential-access"]


def test_ranking_survives_a_changed_half_life(analyst):
    with SessionLocal() as db:
        refresh_ranks(db, replace(ACTIVE, half_life_hours=24))
    with TestClient(api):  # the start of the server repairs the ranks
        pass
    with SessionLocal() as db:
        assert refresh_ranks(db) == 0


def test_api_rights_and_errors(analyst):
    rows = client.get("/api/v1/risk/entities?kind=user&limit=5", headers=analyst).json()
    assert 0 < len(rows) <= 5 and [r["score"] for r in rows] == sorted((r["score"] for r in rows), reverse=True)
    assert client.get("/api/v1/risk/entities/user/nobody-here", headers=analyst).status_code == 404
    assert client.get("/api/v1/risk/entities?kind=planet", headers=analyst).status_code == 422
    assert client.get("/api/v1/risk/entities").status_code in (401, 403)
    assert client.get("/api/v1/risk/entities", headers=_login("demo_user", "UserPass123!")).status_code == 403


def test_protected_address_is_refused_by_hand_too(analyst):
    r = client.post("/api/v1/ips/block", headers=analyst, json={"ip_address": "127.0.0.1", "reason": "test of the allow-list"})
    assert r.status_code == 400 and "allow-list" in r.json()["detail"]
