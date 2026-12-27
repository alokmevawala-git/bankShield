"""The comparison of risk scores on AIT-ADS: published method, measures, and the fast copy of our score. Invented alerts only, the dataset is not needed."""
import random
from dataclasses import replace

import pytest

from eval import ait_ads_risk as e  # noqa: E402  sets the paths
from app.core.config import settings  # noqa: E402
from app.risk.config import ACTIVE  # noqa: E402

T = 1_700_000_000.0


@pytest.fixture(autouse=True)
def option_back(monkeypatch):
    monkeypatch.setattr(settings, "CORRELATION_MACHINES", False)  # engine() changes it; this puts it back


def alert(t, rule="r", host="10.0.0.1", tool="wazuh", level=3, step=None, **more):
    return {"time": T + t, "tool": tool, "rule": rule, "level": level, "priority": None, "tactics": [], "groups": [], "host": host, "ip": None, "raw_ip": None,
            "raw_user": None, "step": step, "unknown": False, **more}


def alerts(seed, n=200):
    rng, t, out = random.Random(seed), 0.0, []
    for _ in range(n):
        t += rng.expovariate(1 / rng.choice((20, 400, 3000)))
        rule = rng.choice("abcde")
        out.append(alert(t, rule, f"10.0.0.{rng.randint(1, 4)}", level=rng.choice((3, 5, 8, 12, 15)), tactics={"a": ["Impact"], "b": ["Discovery"]}.get(rule, [])))
    return out


@pytest.mark.parametrize("seed", [1, 2])
def test_the_fast_copy_scores_like_the_engine(seed):
    rows = alerts(seed)
    ours = e.engine(rows, True, replace(ACTIVE, chain=0))
    assert ours == pytest.approx(e.fast(rows), abs=0.6)  # the engine forgets rests below 0.1 points at other moments
    assert len(set(ours)) > 20


def test_past_only_methods_do_not_look_ahead():
    rows, cut = alerts(3), 120
    for method in (e.NEW, e.OLD, e.ROUTINE):
        assert e.METHODS[method](rows)[:cut] == pytest.approx(e.METHODS[method](rows[:cut]))


def test_accumulation_and_rarity_by_hand():
    # Two alerts 15 s apart in a recording of 120 s, one group, window 60 s with the past only: the second one sees 1 + 0.75
    near = [n for n, _ in e._near_and_expected([30.0, 45.0], 2, 1, 60, False, 0.0, 120.0)]
    assert near == pytest.approx([1, 1.75])
    assert [n for n, _ in e._near_and_expected([30.0, 45.0], 2, 1, 60, True, 0.0, 120.0)] == pytest.approx([1.5, 1.5])
    _, expected = list(e._near_and_expected([30.0, 90.0], 2, 1, 60, False, 0.0, 120.0))[1]
    assert expected == pytest.approx(0.25)  # half the recording, one more alert, average weight 0.5
    assert e.accumulation([30.0, 90.0], 2, 1, 60, False, 0.0, 120.0)[1] == pytest.approx(1 - 0.5 ** (1 / 1.25))
    assert e.rarity([30.0, 90.0], 2, 1, 60, False, 0.0, 120.0)[1] == 1


def test_variety_counts_rules_not_alerts():
    times, one, two = [0.0, 10.0, 20.0], ["a", "a", "a"], ["a", "b", "c"]
    score = lambda rules: e.variety(times, rules, {r: 1.0 for r in "abc"}, 3600, False, 0.0, 86400.0)[-1]
    assert score(one) < score(two)


def test_measures():
    assert e.auroc([1, 2, 3, 4], [False, False, True, True]) == 1 and e.auroc([1, 1], [True, False]) == 0.5
    assert e.auroc([3, 1, 2], [True, True, False], [3, 1, 1]) == 0.75
    assert e.top([5, 5, 1, 1], [True, False, False, False], [1] * 4, 0.25) == 0.5  # one place for two equal alerts
    rows = [alert(0, step="scan"), alert(1, step="scan"), alert(2, step="login"), alert(3), alert(4, unknown=True)]
    m = e.measure(rows, [0, 0, 9, 5, 7])
    assert (m["auroc"], round(m["auroc_alerts"], 3), m["alerts"], m["steps"]) == (0.5, 0.333, 4, 2)


def test_levels():
    assert [e.severity(alert(0, level=n)) for n in (6, 7, 12, 15)] == ["low", "medium", "high", "critical"]
    suricata = alert(0, tool="suricata", priority=1)
    assert (e.severity(suricata), e.level_score(suricata), e.level_score(alert(0, level=15))) == ("high", 0.75, 1)
