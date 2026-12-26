import json
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from demobank.config import Settings
from demobank.events import EventSender

API = "/api/v1"


class Recorder(list):
    put = list.append

    def stats(self):
        return {}


@pytest.fixture
def bank(make):
    def _bank(hardened=False):
        c = make(hardened)
        c.app.state.sender = Recorder()
        return c, c.app.state.sender
    return _bank


def _login(c, username="cust001", password="password123"):
    r = c.post(f"{API}/auth/login", json={"username": username, "password": password})
    if r.status_code == 200:
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return r


def _last(events):
    e = events[-1]
    return e["event_type"], e["severity"], e["username"], e["resource"]


def test_event_types(bank):
    c, ev = bank()
    c.get(f"{API}/admin/users")
    assert _last(ev) == ("unauthorized_access_attempt", "high", None, f"{API}/admin/users")
    _login(c, password="wrong")
    assert _last(ev) == ("login_failed", "medium", "cust001", f"{API}/auth/login")
    _login(c)
    assert _last(ev) == ("login_success", "info", "cust001", f"{API}/auth/login")
    c.get(f"{API}/admin/users")
    assert _last(ev) == ("unauthorized_access_attempt", "high", "cust001", f"{API}/admin/users")
    c.get(f"{API}/accounts")
    assert _last(ev) == ("web_request", "info", "cust001", f"{API}/accounts")
    c.get("/.env")
    assert _last(ev) == ("web_request", "low", None, "/.env")
    c.get(f"{API}/statements/search", params={"q": "'"})
    assert _last(ev)[:2] == ("web_request", "medium")  # the injected SQL failed
    body = {"source_account": "ACC-100000", "destination_account": "ACC-MULE-4400", "amount": 12.5}
    c.post(f"{API}/banking/transfer", json=body)
    assert _last(ev)[0] == "funds_transferred" and ev[-1]["metadata"]["amount"] == 12.5 and ev[-1]["source"] == "api"
    assert ev[-1]["metadata"]["destination_account"] == "ACC-MULE-4400"
    c.post(f"{API}/banking/transfer", json={**body, "amount": 9e8})
    assert _last(ev)[0] == "transfer_refused"
    _login(c, "bankadmin", "admin-demo-1")
    c.get(f"{API}/accounts/ACC-100001/balance")
    assert _last(ev)[:3] == ("data_access", "low", "bankadmin")
    n = len(ev)
    c.get("/health")
    assert len(ev) == n


def test_reading_someone_elses_account_is_not_labelled(bank):
    """The event must not give away that the IDOR was an attack: that is for BankShield to find."""
    c, ev = bank()
    _login(c)
    c.get(f"{API}/accounts/ACC-100000/balance")
    c.get(f"{API}/accounts/ACC-100001/balance")
    own, other = ev[-2:]
    assert {k: v for k, v in own.items() if k not in ("timestamp", "resource")} == \
           {k: v for k, v in other.items() if k not in ("timestamp", "resource")}


def test_blocked_login_is_still_a_failed_login(bank):
    c, ev = bank(hardened=True)
    for _ in range(7):
        _login(c, password="wrong")
    assert [e["metadata"]["status"] for e in ev] == [401] * 5 + [429] * 2
    assert {e["event_type"] for e in ev} == {"login_failed"}


def test_a_login_that_crashes_is_not_reported_as_a_logged_in_user(bank, monkeypatch):
    """PostgreSQL refuses a NUL in the name. BankShield counts the logged-in users of an address and spares it from five on."""
    import demobank.bank
    c, ev = bank()
    monkeypatch.setattr(demobank.bank.bcrypt, "checkpw", lambda *a: 1 / 0)
    crashing = TestClient(c.app, raise_server_exceptions=False)
    assert _login(crashing).status_code == 500
    assert _last(ev) == ("login_failed", "medium", "cust001", f"{API}/auth/login")


def test_no_secrets_in_events(bank):
    c, ev = bank()
    _login(c, password="my-wrong-secret")
    session = _login(c).json()["access_token"]
    c.post(f"{API}/auth/password-reset/request", json={"username": "cust002"})
    reset = c.app.state.outbox["cust002"]
    c.post(f"{API}/auth/password-reset/confirm", json={"username": "cust002", "token": reset, "new_password": "brand-new-pass"})
    c.get(f"{API}/accounts", params={"access_token": session, "Password": "in-the-url"})
    text = json.dumps(list(ev))
    assert [e["event_type"] for e in ev[2:4]] == ["password_reset_requested", "password_changed"]
    for secret in ("my-wrong-secret", "password123", session, reset, "brand-new-pass", "in-the-url"):
        assert secret not in text


def test_attacker_cannot_hide_a_payload(bank):
    c, ev = bank()
    c.get(f"{API}/statements/search?q=hello&q=%27+OR+1%3D1--&user_agent=Mozilla&status=200", headers={"User-Agent": "sqlmap/1.7"})
    m = ev[-1]["metadata"]
    assert m["param.q"] == "hello" and m["param.q.2"] == "' OR 1=1--"
    assert m["user_agent"] == "sqlmap/1.7" and m["status"] == 401
    c.get("/" + "a" * 300 + "/x;%20cat%20y")
    assert len(ev[-1]["resource"]) == 255 and ev[-1]["metadata"]["full_path"].endswith("; cat y")
    c.get(f"{API}/statements/search?q=%00%ff../../etc/passwd")
    assert ev[-1]["metadata"]["param.q"].startswith("\\x00") and "../../etc/passwd" in ev[-1]["metadata"]["param.q"]
    c.get("/x", headers={"X-Forwarded-For": "203.0.113.9"})
    assert ev[-1]["source_ip"] == "testclient"


def _event_size(event):
    return len(json.dumps(event, ensure_ascii=False).encode())


@pytest.mark.parametrize("path,headers", [
    ("/x?q=" + "a" * 9000 + "%27+OR+1%3D1--", {}), ("/x?" + "&".join(["a=1"] * 101), {}), ("/" + "a" * 9000, {}), ("/x", {"User-Agent": "a" * 9000})])
def test_a_request_too_large_to_report_is_refused_and_reported(bank, path, headers):
    c, ev = bank()
    assert c.get(path, headers=headers).status_code == 414
    m = ev[-1]["metadata"]
    assert m["status"] == 414 and m["request_too_large"] and _event_size(ev[-1]) < 5000
    if "OR" in path:
        assert m["query_end"].endswith("%27+OR+1%3D1--")  # padding in front of an attack does not hide it


def test_no_secrets_in_the_event_of_a_refused_request(bank):
    c, ev = bank()
    assert c.get("/x", params={"a": "a" * 9000, "access_token": "my-session"}).status_code == 414
    assert "my-session" not in json.dumps(ev[-1])


@pytest.mark.parametrize("query", ["a=" + "%01" * 2700, "a=" + "%22" * 2700, "&".join(["%00=" + "%ff" * 26] * 98), "a=" + "%F0%9F%98%80" * 670])
def test_the_largest_accepted_request_fits_into_an_event(bank, query):
    c, ev = bank()
    assert 7000 < len(query) and c.get("/x?" + query).status_code == 404
    assert "request_too_large" not in ev[-1]["metadata"] and _event_size(ev[-1]) < 64 * 1024


def test_unhandled_error_is_recorded_and_a_broken_sender_does_not_break_the_bank(make):
    c = make()
    c.app.state.sender = ev = Recorder()

    @c.app.get("/crash")
    def crash():
        raise RuntimeError("boom")
    assert TestClient(c.app, raise_server_exceptions=False).get("/crash").status_code == 500
    assert ev[-1]["metadata"]["status"] == 500
    c.app.state.sender = object()  # has no put()
    assert _login(c).status_code == 200


# --- sender ---

def _wait(condition, seconds=5):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def test_sender_waits_for_bankshield_and_keeps_the_order():
    got, up = [], threading.Event()

    def handler(request):
        if not up.is_set():
            raise httpx.ConnectError("down")
        got.append(json.loads(request.content)["n"])
        return httpx.Response(201)
    s = EventSender("http://127.0.0.1:1/events", retry_s=0.01, transport=httpx.MockTransport(handler))
    for n in range(20):
        s.put({"n": n})
    s.start()
    time.sleep(0.05)
    assert got == [] and s.stats()["waiting"] == 20
    up.set()
    _wait(lambda: s.sent == 20)
    s.stop()
    assert got == list(range(20)) and s.stats() == {"sent": 20, "failed": 0, "dropped": 0, "waiting": 0}


def test_sender_never_repeats_an_event_that_may_have_arrived():
    calls = []

    def handler(request):
        calls.append(json.loads(request.content)["n"])
        if calls[-1] == 0:
            raise httpx.ReadTimeout("slow")
        return httpx.Response({1: 403, 2: 500}.get(calls[-1], 201), text="SECURITY_QUARANTINE")
    s = EventSender("http://127.0.0.1:1/events", transport=httpx.MockTransport(handler))
    for n in range(4):
        s.put({"n": n})
    s.start()
    s.stop()
    assert calls == [0, 1, 2, 3] and (s.sent, s.failed) == (1, 3)


def test_sender_waits_while_bankshield_says_not_now():
    """503 and 429 mean that the event was not stored, so it is sent again, and the later ones wait behind it."""
    answers, got = [503, 429, 503], []

    def handler(request):
        if answers:
            return httpx.Response(answers.pop())
        got.append(json.loads(request.content)["n"])
        return httpx.Response(201)
    s = EventSender("http://127.0.0.1:1/events", retry_s=0.01, transport=httpx.MockTransport(handler))
    for n in range(4):
        s.put({"n": n})
    s.start()
    _wait(lambda: s.sent == 4)
    s.stop()
    assert got == [0, 1, 2, 3] and s.failed == 0


def test_sender_drops_when_full_and_stops_quickly_when_unreachable():
    def handler(request):
        raise httpx.ConnectError("down")
    s = EventSender("http://127.0.0.1:1/events", max_queue=2, transport=httpx.MockTransport(handler))
    for n in range(5):
        s.put({"n": n})
    assert s.dropped == 3
    s.start()
    start = time.monotonic()
    s.stop()
    assert time.monotonic() - start < 2 and not s._thread.is_alive()


@pytest.mark.parametrize("url", ["http://8.8.8.8/events", "http://example.com/events", "http://0.0.0.0/events", "ftp://127.0.0.1/x", "nonsense"])
def test_events_only_go_to_a_local_address(url):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, BANKSHIELD_EVENTS_URL=url)


def test_the_bank_does_not_let_a_client_choose_its_address(monkeypatch):
    """By default uvicorn takes the client address from X-Forwarded-For for connections from this computer."""
    import runpy

    import uvicorn

    import demobank.main
    import demobank.seed
    started = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: started.update(options))
    monkeypatch.setattr(demobank.main, "create_app", lambda settings: type("App", (), {"state": type("S", (), {"engine": None})})())
    monkeypatch.setattr(demobank.seed, "write_files", lambda *a: None)
    runpy.run_module("demobank", run_name="__main__")
    assert started["proxy_headers"] is False
