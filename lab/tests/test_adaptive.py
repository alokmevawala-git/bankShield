import json
from collections import defaultdict
from statistics import mean

import pytest

from lab import adaptive, p8_eval
from lab.generate import build_stream

ATTACKER = "attack"


def stream(strategy, speed="normal", seed=21):
    events, labels = build_stream(adaptive.attacks(strategy), speed, seed)
    return [e for e in events if labels[e["lab_id"]][ATTACKER]], events, labels


def test_strategies_do_not_change_each_other():
    before = json.dumps(adaptive.attacks("no adaptation"))
    for name in adaptive.STRATEGIES:
        adaptive.attacks(name)
    assert json.dumps(adaptive.attacks("no adaptation")) == before


@pytest.mark.parametrize("strategy", list(adaptive.STRATEGIES))
def test_every_strategy_still_carries_out_all_five_attacks(strategy):
    _, events, labels = stream(strategy)
    assert {lab["campaign_id"] for lab in labels.values() if lab["attack"]} == {"A1", "A2", "A3", "A4", "A5"}
    assert any(not labels[e["lab_id"]]["attack"] for e in events)


def test_changing_addresses_uses_many_addresses():
    few, many = (len({e["source_ip"] for e in stream(s)[0]}) for s in ("no adaptation", "changing addresses"))
    assert many > 3 * few


def test_the_scanner_hides_its_name_unless_it_does_not_adapt():
    agents = lambda s: " ".join(e["metadata"].get("user_agent", "") for e in stream(s)[0])
    assert "nikto" in agents("no adaptation") and "nikto" not in agents("under the limits") and "nikto" not in agents("encoded payloads")


def test_under_the_limits_keeps_transfers_below_the_weak_signal():
    attack, _, _ = stream("under the limits", "fast")
    amounts = [e["metadata"]["amount"] for e in attack if "amount" in e["metadata"]]
    assert amounts and max(amounts) < 5000
    senders = defaultdict(set)
    for e in attack:
        if str(e["metadata"].get("destination_account", "")).startswith("ACC-78800"):
            senders[e["metadata"]["destination_account"]].add(e["username"])
    assert len(senders) == 3 and max(map(len, senders.values())) < 5


def test_reversed_order_moves_the_first_step_to_the_end():
    old, new = ({s["id"]: s["at"] for s in next(a for a in adaptive.attacks(n) if a["id"] == "A1")["steps"]} for n in ("no adaptation", "reversed order"))
    assert list(new.values()) == list(old.values())[::-1]


def test_held_out_needs_the_final_flag(monkeypatch):
    monkeypatch.setattr("sys.argv", ["p8_eval", "held-out"])
    monkeypatch.setattr(p8_eval, "one", lambda job: pytest.fail("held-out data was used"))
    with pytest.raises(SystemExit, match="held out"):
        p8_eval.main()


def test_one_stream_and_its_report():
    setting = (24, 5)
    rows = [p8_eval.one((k, "under the limits", "normal", s, setting)) for k in ("risk", "groups") for s in (21, 22)]
    result = rows[0][4]
    assert set(result["attacks"]) == {"A1", "A2", "A3", "A4", "A5"}
    for a in result["attacks"].values():
        assert a[p8_eval.RISK] >= a[p8_eval.ALERTS] and a[p8_eval.COUNT] >= a[p8_eval.ALERTS]  # tickets only add
        assert a["events_with_evidence"] <= a["events"] and (a["hours_to_first"] is not None) == a[p8_eval.RISK]
    every_speed = [(k, n, sp, s, r) for k, n, _, s, r in rows for sp in p8_eval.SPEEDS]
    text = "\n".join(p8_eval.report(every_speed, ["under the limits"], [21, 22]))
    found = mean(a[p8_eval.RISK] for r in rows[:2] for a in r[4]["attacks"].values())
    assert "## Grouping" in text and f"{100 * found:.1f}%" in text
