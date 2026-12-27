import ipaddress
import json

import pytest

from lab import labels as lbl
from lab import runner
from lab.actors import all_scenario_ids, load_scenario
from lab.clock import PROFILES, SimClock, parse_duration
from lab.generate import build_stream

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ALL = all_scenario_ids()


def _bytes(events):
    return json.dumps([lbl._ser(e) for e in events], sort_keys=True)


def test_scenarios_present_and_valid():
    assert {"C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "S4", "S5"} <= set(ALL)
    for sid in ALL:
        scn = load_scenario(sid)
        assert scn["steps"], sid


def test_duration_parsing():
    assert parse_duration("30s") == 30 and parse_duration("5m") == 300 and parse_duration("2h") == 7200
    assert parse_duration("1d") == 86400 and parse_duration(12) == 12.0
    with pytest.raises(ValueError):
        parse_duration("soon")


def test_unknown_speed_rejected():
    with pytest.raises(ValueError):
        SimClock(profile="warp")


@pytest.mark.parametrize("speed", sorted(PROFILES))
def test_replay_order_is_strictly_by_timestamp(speed):
    events, _ = build_stream(ALL, speed=speed, seed=3, noise_ratio=2)
    ts = [e["timestamp"] for e in events]
    assert ts == sorted(ts)
    runner.assert_ordered(events)  # must not raise
    assert [e["lab_id"] for e in events] == [f"E{i:06d}" for i in range(1, len(events) + 1)]


def test_same_seed_gives_identical_output():
    a, la = build_stream(ALL, "normal", seed=11, noise_ratio=3)
    b, lb_ = build_stream(ALL, "normal", seed=11, noise_ratio=3)
    assert _bytes(a) == _bytes(b) and la == lb_


def test_different_seed_differs():
    a, _ = build_stream(["C1", "C3"], "fast", seed=1)
    b, _ = build_stream(["C1", "C3"], "fast", seed=2)
    assert _bytes(a) != _bytes(b)


def test_every_event_has_a_label_and_labels_never_leak_into_events():
    events, labels = build_stream(ALL, "fast", seed=5, noise_ratio=2)
    assert set(labels) == {e["lab_id"] for e in events}
    for e in events:
        assert set(e["metadata"]).isdisjoint({"campaign_id", "step_id", "tactic", "technique", "attack", "label"})
    attack = [v for v in labels.values() if v["attack"]]
    assert attack and all({"campaign_id", "step_id", "tactic", "technique"} <= set(v) for v in attack)


def test_look_alike_steps_are_labeled_benign():
    _, labels = build_stream(["C7"], "fast", seed=1, noise_ratio=0)
    assert {v["kind"] for v in labels.values() if not v["attack"]} == {"utility-bill", "large-purchase", "school-fees"}
    assert {v["step_id"] for v in labels.values() if v["attack"]} == {"split_transfers", "mule_fan_in"}


def test_attacker_and_benign_ips_use_documentation_ranges_only():
    events, _ = build_stream(ALL, "fast", seed=5, noise_ratio=2)
    for e in events:
        ip = ipaddress.ip_address(e["source_ip"])
        assert any(ip in n for n in DOC_NETS), e["source_ip"]


def test_speed_profiles_stretch_the_campaign():
    spans = {}
    for sp in PROFILES:
        ev, lb = build_stream(["C1"], sp, seed=7, noise_ratio=0)
        ts = [e["timestamp"] for e in ev]
        spans[sp] = (max(ts) - min(ts)).total_seconds()
    assert spans["fast"] < spans["normal"] < spans["low-and-slow"]
    assert spans["fast"] < 3600 and spans["low-and-slow"] > 86400


def test_noise_ratio_controls_benign_volume():
    ev, lb = build_stream(["C2"], "fast", seed=4, noise_ratio=10)
    n_attack = sum(v["attack"] for v in lb.values())
    n_benign = len(ev) - n_attack
    assert abs(n_benign - 10 * n_attack) <= 2


def test_write_and_read_roundtrip_with_manifest(tmp_path):
    ev, lb = build_stream(["S2"], "fast", seed=1, noise_ratio=1)
    man = lbl.write_run(tmp_path / "r", ev, lb, {"seed": 1})
    ev2, lb2 = lbl.read_run(tmp_path / "r")
    assert _bytes(ev) == _bytes(ev2) and lb == lb2
    assert man["n_events"] == len(ev) and len(man["events_sha256"]) == 64


def test_offline_replay_detects_sqli_regression_scenario():
    ev, lb = build_stream(["S2"], "fast", seed=1, noise_ratio=0)
    dets, _ = runner.replay_offline(ev)
    assert {d["rule_name"] for d in dets} == {"SQL_INJECTION_INDICATOR"}
    assert len(dets) == 3


# ---- live replay safety (2.6 / 2.8) ----
def test_live_reset_refuses_non_local_database(monkeypatch):
    import pytest
    from lab import runner
    import dotenv
    base = {"POSTGRES_USER": "u", "POSTGRES_PASSWORD": "p", "POSTGRES_PORT": "5432"}
    monkeypatch.setattr(dotenv, "dotenv_values", lambda *_: {**base, "POSTGRES_SERVER": "db.example.com", "POSTGRES_DB": "bankshield"})
    with pytest.raises(RuntimeError, match="Refusing live reset"):
        runner._live_engine()
    monkeypatch.setattr(dotenv, "dotenv_values", lambda *_: {**base, "POSTGRES_SERVER": "localhost", "POSTGRES_DB": "production"})
    with pytest.raises(RuntimeError, match="Refusing live reset"):
        runner._live_engine()


def test_live_reset_keeps_seed_tables():
    from lab import runner
    for keep in ("users", "accounts", "controls", "audit_logs"):
        assert keep not in runner.RESET_TABLES


def test_until_now_only_moves_the_times(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from lab import run_campaigns
    monkeypatch.setattr(run_campaigns, "OUT", tmp_path)
    for extra in ([], ["--until-now"]):
        monkeypatch.setattr("sys.argv", ["x", "--campaigns", "C1", "--run-id", f"r{len(extra)}", *extra])
        run_campaigns.main()
    before, after = ([json.loads(line) for line in (tmp_path / f"r{i}" / "events.jsonl").read_text(encoding="utf-8").splitlines()] for i in (0, 1))
    moved = {datetime.fromisoformat(b["timestamp"]) - datetime.fromisoformat(a["timestamp"]) for a, b in zip(before, after)}
    assert len(moved) == 1 and len(before) == len(after)
    assert abs((datetime.now(timezone.utc) - datetime.fromisoformat(after[-1]["timestamp"])).total_seconds()) < 60
    assert [{k: v for k, v in e.items() if k != "timestamp"} for e in before] == [{k: v for k, v in e.items() if k != "timestamp"} for e in after]
