"""The false alarm count on public web traffic: how a request becomes an event, and how rates are computed. Uses invented requests only."""
import json
import zipfile
from collections import Counter

from eval import wcp_false_alarms as w


def request(url, method="GET", data="", **headers):
    return {"method": method, "url": url, "headers": {"host": "www.example.com", "User-Agent": "Mozilla/5.0", **headers}, "data": data}


def event(url, **headers):
    return w.to_event(w.as_request(request(url, **headers)))


def test_a_request_becomes_the_event_that_the_demo_bank_sends():
    e = event("/a%20b/c?q=red+shoes&token=abc&q=2#part")
    assert (e.resource, e.event_type) == ("/a b/c", "web_request")
    assert e.metadata_json["param.q"] == "red shoes" and e.metadata_json["param.q.2"] == "2"
    assert e.metadata_json["param.token"] == "[REDACTED]" and e.metadata_json["user_agent"] == "Mozilla/5.0"


def test_ordinary_and_attack_requests():
    assert w.alarms(event("/shop?q=red+shoes&id=42")) == {}
    assert set(w.alarms(event("/shop?q=1'%20OR%20'1'='1"))) == {"SQL_INJECTION_INDICATOR"}
    assert set(w.alarms(event("/get?file=../../etc/passwd"))) == {"PATH_TRAVERSAL_INDICATOR"}
    assert set(w.alarms(event("/get?h=1;cat%20x"))) == {"COMMAND_INJECTION_EXPLOIT"}
    assert set(w.alarms(event("/", **{"User-Agent": "sqlmap/1.8"}))) == {"NETWORK_RECON_SCANNER"}


def test_domain():
    assert [w.domain(h) for h in ("www.shop.com", "a.b.shop.co.il:443", "shop.com", "x.shop.de")] == ["shop.com", "shop.co.il", "shop.com", "shop.de"]


def test_body_fields():
    form, js = {"content-type": "application/x-www-form-urlencoded; charset=UTF-8"}, {"content-type": "text/plain"}
    assert list(w.body_fields(request("/", data="a=1+2&b=", **form)).values()) == ["1 2", ""]
    assert sorted(w.body_fields(request("/", data='{"a": ["x", {"b": "y"}], "n": 3}', **js)).values()) == ["x", "y"]
    assert w.body_fields(request("/", data="free text", **js)) is None and w.body_fields(request("/")) is None
    assert w.body_fields(request("/", data='{"a": "' + "x" * 9000 + '"}', **js)) is None


def test_counting_a_whole_archive(tmp_path, monkeypatch):
    rows = [request("/"), request("/a?f=../../etc/passwd"), request("/a?f=../../etc/passwd"),
            request("/b", "POST", '{"q": "1\' OR \'1\'=\'1"}', host="track.other.net", **{"content-type": "application/json"})]
    with zipfile.ZipFile(tmp_path / "legitimate.zip", "w") as z:
        z.writestr("Legitimate/a.json", json.dumps(rows))
    monkeypatch.setattr(w, "RAW", tmp_path)
    totals, patterns, examples, facts, seen, n = w.one(["Legitimate/a.json"])
    main, visited, bodies = w.table(totals), w.table(totals, keep=lambda k: k[2]), w.table(totals, "body ", "bodies")
    assert (main[w.ANY]["false_alarms"], main[w.ANY]["of"], main["PATH_TRAVERSAL_INDICATOR"]["per_10000"]) == (2, 4, 5000.0)
    assert (visited[w.ANY]["of"], visited[w.ANY]["websites"], len(seen), len(examples)) == (3, 1, 3, 2)
    assert (bodies["SQL_INJECTION_INDICATOR"]["false_alarms"], bodies[w.ANY]["of"]) == (1, 1)
    assert facts["with a body"] == 1 and sum(patterns.values()) == 3 and n == 1


def test_the_interval_follows_the_websites():
    """All alarms on one of 20 sites: the interval must be far wider than for the same alarms spread evenly."""
    one = {i: Counter(requests=100, hit=20 * (i == 0)) for i in range(20)}
    even = {i: Counter(requests=100, hit=1) for i in range(20)}
    assert w.interval(even, "hit", "requests") == [100.0, 100.0]
    low, high = w.interval(one, "hit", "requests")
    assert low == 0 and high >= 200
