"""Limits for event senders (P6.3): size, fields and rate. The bad values came from a check on PostgreSQL before the limits existed."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app.core import limits
from app.core.config import settings
from app.core.limits import RateLimiter, event_limiter
from app.main import app
from tests.conftest import INGEST_HEADERS, session

client = TestClient(app, client=("192.0.2.60", 5000))
EVENT = {"source": "web", "event_type": "web_request", "source_ip": "192.0.2.61", "resource": "/limits-test"}
JSON = {**INGEST_HEADERS, "Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def fresh_limiter():
    event_limiter.clear()
    yield
    event_limiter.clear()


def post(body, headers=JSON, **kw):
    return client.post("/api/v1/events", content=body if isinstance(body, (str, bytes)) or not isinstance(body, dict) else json.dumps(body), headers=headers, **kw)


def with_metadata(raw):
    return json.dumps(EVENT)[:-1] + f', "metadata": {raw}}}'


def listed():
    return client.get("/api/v1/events?source_ip=192.0.2.61&limit=500", headers=session("analyst"))


# ---------------------------------------------------------------- size
def sized(n):
    empty = len(with_metadata('{"q": ""}'))
    return with_metadata('{"q": "%s"}' % ("a" * (n - empty)))


def test_body_size_limit_is_exact():
    assert post(sized(settings.MAX_BODY_BYTES)).status_code == 201
    assert post(sized(settings.MAX_BODY_BYTES + 1)).status_code == 413


def test_a_client_cannot_lie_about_the_size():
    def chunks():  # sent without a Content-Length
        for _ in range(100):
            yield b"a" * 1000
    assert post(chunks()).status_code == 413

    r = post(b"a" * (settings.MAX_BODY_BYTES * 16 + 1))
    assert r.status_code == 413 and r.headers["connection"] == "close"


def test_the_limit_holds_for_every_endpoint_and_needs_no_login():
    assert client.post("/api/v1/auth/login", json={"username": "a" * 70_000, "password": "x"}).status_code == 413
    assert post(sized(70_000), headers={}).status_code == 413


def test_normal_requests_still_arrive_complete():
    def chunks():
        text = json.dumps({**EVENT, "metadata": {"q": "x" * 3000}}).encode()
        yield from (text[i:i + 100] for i in range(0, len(text), 100))
    assert post(chunks()).status_code == 201


# ---------------------------------------------------------------- fields
@pytest.mark.parametrize("field,size", [("source", 50), ("event_type", 50), ("username", 50), ("source_ip", 45), ("resource", 255)])
def test_fields_fit_their_columns(field, size):
    assert post({**EVENT, field: "9" * size}).status_code == 201  # stored in PostgreSQL
    r = post({**EVENT, field: "9" * (size + 1)})
    assert r.status_code == 422 and r.json()["detail"][0]["loc"] == ["body", field]


@pytest.mark.parametrize("bad", [
    {"source": ""}, {"event_type": ""}, {"source_ip": ""}, {"severity": "apocalyptic"}, {"severity": 5}, {"username": "a\0b"},
    {"resource": "\ud800"}, {"timestamp": "yesterday"}, {"metadata": "text"}, {"metadata": ["list"]}])
def test_invalid_fields_are_refused(bad):
    assert post({**EVENT, **bad}).status_code == 422


@pytest.mark.parametrize("metadata", [
    '{"amount": NaN}', '{"amount": -Infinity}', '{"amount": 1e999}', '{"q": "a\\u0000b"}', '{"q": "\\ud800"}', '{"\\udfff": 1}', '{"a": [{"b": "\\u0000"}]}',
    '{"a":' * 11 + "1" + "}" * 11, '{"a":' * 900 + "1" + "}" * 900])
def test_values_that_would_break_the_console_are_refused(metadata):
    before = len(listed().json())
    assert post(with_metadata(metadata)).status_code == 422
    after = listed()
    assert after.status_code == 200 and len(after.json()) == before


def test_extreme_nesting_is_refused_too():
    assert post(with_metadata('{"a":' * 9000 + "1" + "}" * 9000)).status_code in (400, 422)


def test_ordinary_unusual_values_pass():
    r = post({**EVENT, "severity": "HIGH", "username": None, "metadata": {"name": "Zoë 😀 O'Brien", "list": [1, 2.5, None, True], "deep": {"a": {"b": {}}}}})
    assert r.status_code == 201


def test_an_error_does_not_repeat_the_input():
    r = client.post("/api/v1/auth/login", json={"username": ["x"], "password": {"my": "secret-value"}})
    assert r.status_code == 422 and "secret-value" not in r.text


def test_a_refused_event_is_logged_without_its_content(caplog):
    post({**EVENT, "username": "very-private-" * 10})
    assert "Refused an invalid event" in caplog.text and "username" in caplog.text and "very-private" not in caplog.text


# ---------------------------------------------------------------- rate
def test_rate_limit_answers_429_and_stores_nothing(monkeypatch):
    monkeypatch.setattr(settings, "INGEST_RATE_PER_SECOND", 0.01)
    monkeypatch.setattr(settings, "INGEST_BURST", 5)
    before = len(listed().json())
    with ThreadPoolExecutor(5) as pool:
        codes = sorted(pool.map(lambda _: post(EVENT).status_code, range(12)))
    assert codes == [201] * 5 + [429] * 7 and len(listed().json()) == before + 5
    r = post(EVENT)
    assert r.status_code == 429 and 1 <= int(r.headers["retry-after"]) <= 100
    # Another sender has its own share, and other endpoints are not limited.
    assert TestClient(app, client=("192.0.2.62", 5000)).post("/api/v1/events", json=EVENT, headers=INGEST_HEADERS).status_code == 201


def test_strangers_do_not_use_up_the_share(monkeypatch):
    monkeypatch.setattr(settings, "INGEST_RATE_PER_SECOND", 0.01)
    monkeypatch.setattr(settings, "INGEST_BURST", 1)
    assert {post(EVENT, headers={"Authorization": "Bearer wrong"}).status_code for _ in range(5)} == {401}
    assert post(EVENT).status_code == 201


def test_zero_switches_the_limit_off(monkeypatch):
    monkeypatch.setattr(settings, "INGEST_RATE_PER_SECOND", 0)
    monkeypatch.setattr(settings, "INGEST_BURST", 1)
    assert {post(EVENT).status_code for _ in range(5)} == {201}


def test_bucket_refills_and_forgets_idle_senders(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(limits.time, "monotonic", lambda: now[0])
    r = RateLimiter()
    assert [r.wait_for("a", 10, 3) for _ in range(4)] == [0, 0, 0, pytest.approx(0.1)]
    now[0] += 0.1
    assert r.wait_for("a", 10, 3) == 0 and r.wait_for("a", 10, 3) > 0
    now[0] += 3600  # never more than the burst, however long the pause
    assert [r.wait_for("a", 10, 3) > 0 for _ in range(4)] == [False, False, False, True]
    for i in range(3000):
        now[0] += 1
        r.wait_for(f"s{i}", 10, 3)
    assert len(r._buckets) <= r.MAX_SENDERS + 1
