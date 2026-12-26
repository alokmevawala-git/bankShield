"""The bank refuses the addresses that BankShield has blocked (G58). With the real BankShield: test_end_to_end.py."""
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from demobank.blocklist import BlockList
from demobank.config import Settings
from demobank.tests.test_events import Recorder, _wait

API = "/api/v1"
BAD = "198.51.100.7"
URL = "http://127.0.0.1:1/api/v1/ips/blocklist"


def _in(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _entry(address, end=None):
    return {"ip_address": address, "expires_at": end}


class Server:
    """Stands in for BankShield. `answer` is a list of blocks, a finished response, or an error to raise."""
    def __init__(self, answer):
        self.answer, self.requests = answer, []

    def __call__(self, request):
        self.requests.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer if isinstance(self.answer, httpx.Response) else httpx.Response(200, json=self.answer)


@pytest.fixture
def fetch():
    """fetch(answer) returns a list that has asked once, and the server, whose answer can be changed."""
    def _fetch(answer):
        server = Server(answer)
        blocks = BlockList(URL, "secret-token", transport=httpx.MockTransport(server))
        blocks.again = lambda: blocks._refresh(client)
        client = httpx.Client(transport=blocks._transport, headers=blocks._headers)
        blocks.again()
        return blocks, server
    return _fetch


@pytest.fixture
def bank(make, fetch):
    def _bank(*entries):
        app = make(BLOCKLIST=True).app
        app.state.sender = events = Recorder()
        app.state.blocklist, _ = fetch(list(entries))
        return (lambda address: TestClient(app, client=(address, 5000))), events
    return _bank


# --- requests ---

def test_a_blocked_address_reaches_no_endpoint_and_is_still_reported(bank):
    at, events = bank(_entry(BAD))
    reached = []
    at(BAD).app.add_api_route("/probe", lambda: reached.append(1))
    login = {"username": "cust001", "password": "password123"}
    r = at(BAD).post(f"{API}/auth/login", json=login)
    assert r.status_code == 403 and r.json() == {"detail": "Forbidden"}
    for path in ("/probe", "/docs", "/openapi.json", "/nothing", f"{API}/admin/users", "/health/", "/x?q=" + "a" * 9000):
        assert at(BAD).get(path).status_code == 403, path
    assert reached == [] and len(events) == 8
    for event in events:
        assert (event["source_ip"], event["event_type"], event["severity"]) == (BAD, "web_request", "low")
        assert event["metadata"]["status"] == 403 and event["metadata"]["blocked_address"] is True
    assert "password123" not in json.dumps(list(events))
    assert at("198.51.100.8").get("/probe").status_code == 200 and reached == [1]
    assert "blocked_address" not in events[-1]["metadata"]


def test_an_attack_in_a_refused_request_is_still_reported(bank):
    at, events = bank(_entry(BAD))
    at(BAD).get(f"{API}/statements/search", params={"q": "' OR 1=1--"})
    assert events[-1]["metadata"]["param.q"] == "' OR 1=1--"


def test_only_the_address_that_connected_counts(bank):
    at, _ = bank(_entry(BAD))
    assert at("198.51.100.8").get("/x", headers={"X-Forwarded-For": BAD}).status_code == 404
    assert at(BAD).get("/x", headers={"X-Forwarded-For": "198.51.100.8", "X-Real-IP": "198.51.100.8"}).status_code == 403


@pytest.mark.parametrize("listed,connects", [
    (BAD, f"::ffff:{BAD}"), (f"::ffff:{BAD}", BAD), ("2001:db8::1", "2001:0DB8:0:0:0:0:0:1"), ("2001:DB8:0::1", "2001:db8::1")])
def test_another_spelling_does_not_avoid_the_block(bank, listed, connects):
    at, _ = bank(_entry(listed))
    assert at(connects).get("/x").status_code == 403


def test_health_stays_open_and_shows_only_numbers(bank):
    at, events = bank(_entry(BAD), _entry("198.51.100.9", _in(-1)))
    r = at(BAD).get("/health")
    state = r.json()["blocklist"]
    assert r.status_code == 200 and events == []
    assert state["on"] and state["current"] and state["blocked"] == 1 and datetime.fromisoformat(state["updated"])
    assert BAD not in r.text


# --- the list ---

def test_a_block_ends_on_time_without_bankshield(fetch):
    blocks, server = fetch([_entry(BAD, _in(0.3)), _entry("198.51.100.9")])
    server.answer = httpx.ConnectError("down")
    blocks.again()
    assert blocks.is_blocked(BAD)
    time.sleep(0.35)
    assert not blocks.is_blocked(BAD) and blocks.is_blocked("198.51.100.9")


def test_a_released_address_is_served_again(fetch):
    blocks, server = fetch([_entry(BAD)])
    server.answer = []
    blocks.again()
    assert not blocks.is_blocked(BAD)


@pytest.mark.parametrize("failure", [
    httpx.ConnectError("down"), httpx.ReadTimeout("slow"), httpx.Response(401), httpx.Response(403), httpx.Response(500), httpx.Response(503),
    httpx.Response(302, headers={"location": "http://127.0.0.1:2/"}), httpx.Response(200, text="<html>"), httpx.Response(200, json={"detail": "x"}),
    httpx.Response(200, json=[{"ip_address": "198.51.100.8"}]), httpx.Response(200, json=[_entry("198.51.100.8", "soon")]),
    httpx.Response(200, json=[_entry("198.51.100.8", "2099-01-01T00:00:00")]), httpx.Response(200, json=[_entry(5)])])
def test_after_a_failure_the_last_list_stays_and_one_warning_is_logged(fetch, caplog, failure):
    caplog.set_level(logging.WARNING, "demobank.blocklist")
    blocks, server = fetch([_entry(BAD)])
    updated = blocks.stats()["updated"]
    server.answer = failure
    for _ in range(3):
        blocks.again()
    assert blocks.is_blocked(BAD) and not blocks.is_blocked("198.51.100.8")
    assert blocks.stats() == {"on": True, "current": False, "updated": updated, "blocked": 1}
    assert len(caplog.records) == 1 and "secret-token" not in caplog.text
    server.answer = []
    blocks.again()
    assert blocks.stats()["current"] and not blocks.is_blocked(BAD)
    server.answer = failure
    blocks.again()
    assert len(caplog.records) == 3  # it works again, and the next failure


def test_without_any_list_yet_everyone_passes(fetch):
    blocks, _ = fetch(httpx.ConnectError("down"))
    assert not blocks.is_blocked(BAD)
    assert blocks.stats() == {"on": True, "current": False, "updated": None, "blocked": 0}


def test_requests_do_not_wait_for_a_slow_bankshield(make):
    asked, go_on = threading.Event(), threading.Event()

    def slow(request):
        asked.set()
        go_on.wait(10)
        return httpx.Response(200, json=[_entry(BAD)])
    app = make(BLOCKLIST=True).app
    app.state.sender = _NoSender()
    app.state.blocklist = BlockList(URL, every_s=0.01, transport=httpx.MockTransport(slow))
    with TestClient(app, client=(BAD, 5000)) as c:
        assert asked.wait(5)
        start = time.monotonic()
        assert c.get("/x").status_code == 404 and time.monotonic() - start < 2
        go_on.set()
        _wait(lambda: app.state.blocklist.stats()["current"])
        assert c.get("/x").status_code == 403
    assert not app.state.blocklist._thread.is_alive()


class _NoSender(Recorder):
    def start(self):
        pass

    stop = start


def test_the_list_is_fetched_with_the_token_next_to_the_events(fetch):
    _, server = fetch([])
    assert server.requests[0].method == "GET" and server.requests[0].headers["authorization"] == "Bearer secret-token"
    settings = Settings(_env_file=None, BANKSHIELD_EVENTS_URL="http://192.168.56.10:8000/api/v1/events")
    assert settings.blocklist_url == "http://192.168.56.10:8000/api/v1/ips/blocklist"


# --- the switch ---

def test_the_switch_is_off_by_default(make, monkeypatch):
    monkeypatch.delenv("DEMOBANK_BLOCKLIST", raising=False)
    c = make()
    assert Settings(_env_file=None).BLOCKLIST is False and c.app.state.blocklist is None
    assert c.get("/health").json()["blocklist"] == {"on": False}


def test_the_switch_turns_the_check_on(make, monkeypatch):
    monkeypatch.setenv("DEMOBANK_BLOCKLIST", "true")
    app = make().app
    assert app.state.blocklist.url == app.state.settings.blocklist_url
