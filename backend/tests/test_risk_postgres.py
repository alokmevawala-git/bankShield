"""Entity risk through the API on PostgreSQL: parallel events and access rights (P5)."""
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.main import app as api
from app.models.ips import BlockedIP
from app.risk.config import ACTIVE
from app.risk.engine import refresh_ranks
from app.services.ips_service import IPSService
from tests.conftest import INGEST_HEADERS, new_address, session

client = TestClient(api)


@pytest.fixture(scope="module")
def analyst():
    return session("analyst")


def _failed_login(user):
    body = {"source": "web", "event_type": "login_failed", "username": user, "source_ip": new_address(), "resource": "/login"}
    return client.post("/api/v1/events", headers=INGEST_HEADERS, json=body).status_code


def test_parallel_events_lose_no_points(analyst):
    user = f"risk{uuid.uuid4().hex[:10]}"

    def send(_):
        return _failed_login(user)
    with ThreadPoolExecutor(4) as pool:
        assert set(pool.map(send, range(4))) == {201}
    view = client.get(f"/api/v1/risk/entities/user/{user.upper()}", headers=analyst).json()
    assert view["score"] == 40 and len(view["contributions"]) == 4 and view["tactics"] == ["credential-access"]


def test_ranking_survives_a_changed_half_life(analyst):
    assert _failed_login("ranked") == 201
    with SessionLocal() as db:
        assert refresh_ranks(db, replace(ACTIVE, half_life_hours=24)) > 0
    with TestClient(api):  # the start of the server repairs the ranks
        pass
    with SessionLocal() as db:
        assert refresh_ranks(db) == 0


def test_api_rights_and_errors(analyst):
    assert _failed_login("listed") == 201
    rows = client.get("/api/v1/risk/entities?kind=user&limit=5", headers=analyst).json()
    assert 0 < len(rows) <= 5 and [r["score"] for r in rows] == sorted((r["score"] for r in rows), reverse=True)
    assert client.get("/api/v1/risk/entities/user/nobody-here", headers=analyst).status_code == 404
    assert client.get("/api/v1/risk/entities?kind=planet", headers=analyst).status_code == 422
    assert client.get("/api/v1/risk/entities").status_code in (401, 403)
    assert client.get("/api/v1/risk/entities", headers=session("demo_user")).status_code == 403


def test_protected_address_is_refused_by_hand_too(analyst):
    r = client.post("/api/v1/ips/block", headers=analyst, json={"ip_address": "127.0.0.1", "reason": "test of the allow-list"})
    assert r.status_code == 400 and "allow-list" in r.json()["detail"]


def test_two_events_can_block_the_same_address_at_once():
    """Found by the load test in P8: the second block failed on the unique address, and its event was left half analysed."""
    address = new_address()

    def block():
        with SessionLocal() as db:
            return IPSService.quarantine_ip(address, "second", db=db).reason
    with ThreadPoolExecutor(1) as pool, SessionLocal() as first:
        first.add(BlockedIP(ip_address=address, reason="first"))
        first.flush()  # stored but not committed, so the second one cannot see it yet
        second = pool.submit(block)
        with pytest.raises(TimeoutError):
            second.result(timeout=1)
        first.commit()
        assert second.result(timeout=20) == "second"
    with SessionLocal() as db:
        assert [b.reason for b in db.query(BlockedIP).filter(BlockedIP.ip_address == address)] == ["second"]
