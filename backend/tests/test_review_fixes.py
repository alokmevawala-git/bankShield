"""Faults found in the project review of 2026-12-29 (improvement/PROJECT_REVIEW.md)."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.core.middleware import IPSFirewallCache
from app.main import app
from app.models.ips import BlockedIP
from app.services.ips_service import IPSService
from tests.conftest import INGEST_HEADERS, new_address, session

client = TestClient(app, client=("127.0.0.1", 50000), raise_server_exceptions=False)


def block(**values):
    return client.post("/api/v1/ips/block", json={"ip_address": new_address(), "reason": "test", **values}, headers=session("analyst"))


@pytest.mark.parametrize("values", [
    {"expires_in_hours": 0},         # was a block without an end
    {"expires_in_hours": -1},        # was recorded as a block, and blocked nobody
    {"expires_in_hours": 10**12},    # was a crash
    {"reason": "x" * 256},           # was a crash
    {"reason": "  "},
    {"ip_address": "not an address"},  # was stored as a block that can never match
])
def test_a_block_that_cannot_work_is_refused(values):
    assert block(**values).status_code in (400, 422)


def test_a_person_can_still_block_without_an_end():
    answer = block(expires_in_hours=None)
    assert answer.status_code == 201 and answer.json()["expires_at"] is None


@pytest.mark.parametrize("hours", [None, 48])
def test_an_automatic_block_does_not_shorten_the_block_of_a_person(hours):
    address = new_address()
    before = block(ip_address=address, expires_in_hours=hours).json()
    with SessionLocal() as db:
        IPSService.quarantine_ip(address, "Auto-quarantine: test", db=db)
        row = db.query(BlockedIP).filter(BlockedIP.ip_address == address).one()
        assert row.is_active and row.quarantined_by == "analyst:analyst" and row.reason == "test"
        assert row.expires_at == (datetime.fromisoformat(before["expires_at"]) if hours else None)
    assert IPSFirewallCache.active()[address] == row.expires_at


def test_an_automatic_block_extends_a_shorter_one():
    address = new_address()
    block(ip_address=address, expires_in_hours=1)
    with SessionLocal() as db:
        assert IPSService.quarantine_ip(address, "again", db=db).expires_at > datetime.now(timezone.utc) + timedelta(minutes=110)


def test_a_person_can_shorten_a_block():
    address = new_address()
    block(ip_address=address, expires_in_hours=None)
    assert block(ip_address=address, expires_in_hours=1).json()["expires_at"]


@pytest.mark.parametrize("path", ["/incidents/{n}", "/incidents/{n}/chain", "/detections/{n}", "/incidents?skip={n}", "/detections?skip={n}", "/events?skip={n}"])
def test_a_number_too_large_for_the_database_is_no_crash(path):
    assert client.get("/api/v1" + path.format(n=10**20), headers=session("analyst")).status_code in (404, 422)


def test_an_empty_note_is_refused():
    assert client.post("/api/v1/incidents/1/notes", json={"note": " \n"}, headers=session("analyst")).status_code == 422


def test_an_incident_names_who_wrote_a_note_and_the_address_to_block():
    """The console showed "System" for every note and never offered to block the address: the server sent neither."""
    address = new_address()
    client.post("/api/v1/events", headers=INGEST_HEADERS, json={"source": "web", "event_type": "http_request", "source_ip": address, "resource": "/search",
                                                                "metadata": {"q": "' OR 1=1 --"}})
    analyst = session("analyst")
    incident = next(i for i in client.get("/api/v1/incidents", params={"limit": 200}, headers=analyst).json()
                    if client.get(f"/api/v1/incidents/{i['id']}", headers=analyst).json()["source_ip"] == address)
    path = f"/api/v1/incidents/{incident['id']}"
    assert client.post(f"{path}/notes", json={"note": "seen"}, headers=analyst).status_code == 201
    detail = client.get(path, headers=analyst)
    assert [n["author"] for n in detail.json()["notes"] if n["note"] == "seen"] == ["analyst"]
    assert all(n["author"] is None for n in detail.json()["notes"] if n["author_id"] is None)
    assert "password" not in detail.text


@pytest.mark.parametrize("text", ["junk", "198.51.100.999"])
def test_the_block_check_does_not_call_a_wrong_address_clean(text):
    assert client.get(f"/api/v1/ips/status/{text}", headers=session("analyst")).status_code == 400
