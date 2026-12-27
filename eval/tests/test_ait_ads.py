"""The evaluation on AIT-ADS: the fast copy of the grouping equals the engine, and the measures. Invented alerts only, the dataset is not needed."""
import random

import pytest

from eval import ait_ads_eval as e  # noqa: E402  sets the paths
from app.correlation.config import V2, chosen  # noqa: E402
from dataclasses import replace  # noqa: E402

fit = e.fit
NAMES = ("scan", "login failed", "login", "cpu", "new user")


def alerts(seed, n=250):
    rng, t, out = random.Random(seed), 1_700_000_000.0, []
    for _ in range(n):
        t += rng.expovariate(1 / rng.choice((20, 400, 3000)))
        rule = rng.choice(NAMES)
        out.append({"time": t, "tool": "wazuh", "rule": rule, "level": 3, "tactics": rng.choice(([], ["Impact"], ["Discovery"])), "host": f"10.0.0.{rng.randint(1, 5)}",
                    "groups": {"login": ["authentication_success"], "login failed": ["authentication_failed"]}.get(rule, []),
                    "raw_ip": rng.choice((None, "bad", *(f"192.0.2.{i}" for i in range(4)))), "raw_user": rng.choice((None, None, *(f"User{i}" for i in range(7)))),
                    "attack": "a" if rng.random() < 0.7 else "b", "step": rng.choice((None, None, "one", "two")), "unknown": False})
    return out


def groups(cluster):
    found = {}
    for i, c in enumerate(cluster):
        found.setdefault(c, []).append(i)
    return sorted(found.values())


@pytest.mark.parametrize("window, routine", [(1, 5), (2, 0), (0.5, 2), (8, 3)])
def test_the_fast_copy_groups_like_the_engine(window, routine):
    rows = alerts(int(window * 10) + routine)
    config = replace(V2, machines=True, machine_window_hours=window, routine_alerts=routine)
    cluster = fit.engine(rows, True, config)
    assert 1 < len(set(cluster)) < len(rows)
    assert groups(cluster) == groups(e.fast(rows, window, routine))


def test_the_frozen_settings():
    c = chosen(2, True)
    assert (c.machines, c.machine_window_hours, c.routine_alerts) == (True, 1, 5) and replace(c, machines=False) == V2


def test_other_attacks_count_as_wrong():
    rows = [{"attack": a, "step": s, "unknown": False} for a, s in (("a", "one"), ("a", "one"), ("b", "one"), ("b", None))]
    r = e.measure(rows, [1, 1, 1, 2])
    assert (round(r["a"]["precision"], 3), r["a"]["recall"], round(r["b"]["precision"], 3), r["a"]["best_ordinary"]) == (0.667, 1, 0.333, 1)


def test_the_simple_methods():
    rows = [{"time": t, "host": h, "rule": "r", "raw_ip": None} for t, h in ((0, "x"), (600, "y"), (1200, "x"), (9000, "x"))]
    assert groups(e.SIMPLE[e.TIME](rows)) == [[0, 1, 2], [3]]
    assert groups(e.SIMPLE[e.MACHINE](rows)) == [[0, 2], [1], [3]]
    assert len(groups(e.SIMPLE[e.ADDRESS](rows))) == 4
    assert e.routine_flags([{"time": i, "host": "x", "rule": "r"} for i in range(4)] + [{"time": 2 * e.DAY, "host": "x", "rule": "r"}], 2) == [False, False, True, True, False]
