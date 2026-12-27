import xml.etree.ElementTree as ET

import pytest

from eval import significance as sg
from lab.multiseed import SPEEDS


def test_sign_flip_known_values():
    assert sg.sign_flip([1.0] * 10) == 2 / 2 ** 10  # all on one side: only the two extreme flips are as far from 0
    assert sg.sign_flip([1.0, -1.0]) == 1.0
    assert sg.sign_flip([0.0] * 5) == 1.0
    assert sg.sign_flip([3, 1, 1, -1]) == sg.sign_flip([-3, -1, -1, 1]) == 8 / 16  # 3+1+1+1 once and 3+1+1-1 three times, and their mirrors


def test_holm_known_values_and_order():
    assert sg.holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert sg.holm([0.9, 0.8]) == [1.0, 1.0]
    assert sg.holm([]) == []


def results(correct):
    """Three seeds. At low-and-slow the third seed has no alerts, so that cell cannot be paired."""
    method = lambda f1, n: {"f1": f1, "alerts": n}
    seeds = [1, 2, 3]
    correlation = {"seeds": seeds, "runs": [{"stream": "s", "speed": sp, "seed": s, "methods": {sg.FULL: method(0.8 + correct, 0 if (sp, s) == ("low-and-slow", 3) else 5), sg.IP_ONLY: method(0.8, 5)}}
                                             for sp in SPEEDS for s in seeds]}
    risk = {"runs": [{"job": ["s", sp, s], "alerts_alone": 0.5, "accumulated risk": {"found": 0.9}, "simple count 5 in 24 h": {"found": 0.8}} for sp in SPEEDS for s in seeds]}
    return correlation, risk


def test_differences_are_paired_and_incomplete_cells_left_out():
    rq1, alone, count = sg.families(*results(0.1)).values()
    assert set(rq1) == {("s", "fast"), ("s", "normal")} and len(alone) == len(count) == 3
    assert sg.per_seed(rq1) == pytest.approx([10] * 3) and sg.per_seed(alone) == pytest.approx([40] * 3) and sg.per_seed(count) == pytest.approx([10] * 3)


def test_three_seeds_can_never_be_clear():
    text, data = sg.test_report(sg.families(*results(-0.1)))
    assert all(m["p"] == 0.25 for m in data["main"].values())
    assert not any("| yes" in line for line in text) and any("-10.0" in line for line in text)


def item(event, who, points, entity=("ip", "192.0.2.1")):
    from datetime import datetime, timedelta, timezone
    return (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=event), event, who, entity, "rule", "t", points, None, 0)


def test_a_higher_limit_never_finds_more():
    from lab.risk_eval import BENIGN
    who = ("A", 0)
    items = [item(i, who, 30) for i in range(1, 6)] + [item(i + 10, BENIGN, 30, ("ip", "192.0.2.9")) for i in range(1, 4)]
    data = {"job": ("s", "low-and-slow", 1), "attacks": {who: items[0][0]}, "alerted": {}, "false_alerts": 0, "items": items, "users": {}, "benign_ips": set()}
    rows = [sg.sweep_one(("count", n, 24, [data])) for n in (2, 4, 6)]
    assert [r["found"] for r in rows] == [1, 1, 0] and [r["false"] for r in rows] == [1, 0, 0]
    assert rows[0]["precision"] == 0.5 and rows[2]["precision"] is None and rows[0]["recall"] == 1
    sweep_risk = [sg.sweep_one(("risk", t, None, [data]))["tickets"] for t in (40, 1000)]
    assert sweep_risk[0] > 0 and sweep_risk[1] == 0


def test_charts_are_valid_svg_with_every_point_inside():
    chosen = {"ticket": 60, "count": 5, "count_window_hours": 24}
    rows = [{"kind": k, "limit": v, "found": 0.9 - i / 100, "slow": 0.8 - i / 100, "false": 5 - i / 10, "tickets": 9, "precision": 0.7 + i / 100, "recall": 0.6 - i / 100}
            for k, limits in (("risk", sg.TICKETS), ("count", sg.COUNTS)) for i, v in enumerate(limits)]
    for chart in (sg.sweep_chart(rows, chosen, 0.7, 0.55), sg.pr_chart(rows, chosen)):
        root = ET.fromstring(chart)
        _, _, width, height = map(float, root.get("viewBox").split())
        dots = root.findall("{http://www.w3.org/2000/svg}circle")
        assert len(dots) >= len(rows) and all(0 < float(d.get("cx")) < width and 0 < float(d.get("cy")) < height for d in dots)
