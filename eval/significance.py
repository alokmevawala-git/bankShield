"""P8.3 and P8.4: significance tests for RQ1 and RQ2, precision-recall curves and the sweep of the ticket limit.

  backend\\.venv-win\\Scripts\\python -m eval.significance [--workers 9]

Run lab.correlation_eval final and lab.risk_eval final first: the tests use their results and replays (seeds 11 to 20).
Plain Python, because scipy and matplotlib are not dependencies of the project. Nothing is chosen here: the sweep shows
what other limits would have given, it does not change the one in use.
"""
import argparse
import json
import multiprocessing as mp
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from itertools import product
from pathlib import Path
from statistics import mean

from lab import risk_eval
from lab.correlation_eval import FULL, difference
from lab.labels import git_sha
from lab.multiseed import SPEEDS
from lab.risk_eval import ACTIVE, FINAL_SEEDS, RESULTS, STREAMS, Count, Risk, cells, rate, run

IP_ONLY = "same source IP"
TICKETS = tuple(range(20, 201, 10))
COUNTS = tuple(range(1, 16))
CHARTS = Path(RESULTS)


# ---------------------------------------------------------------- statistics
def sign_flip(xs):
    """Exact two-sided p-value of a paired sign-flip test on the mean difference.

    Under the null hypothesis each difference is as likely to be positive as negative, so all 2^n ways to set the signs
    are equally likely. p is the share of them with a mean at least as far from 0 as the one seen."""
    seen = abs(sum(xs))
    flips = [abs(sum(s * x for s, x in zip(signs, xs))) for signs in product((1, -1), repeat=len(xs))]
    return sum(f >= seen - 1e-9 for f in flips) / len(flips)


def holm(ps):
    """Holm's step-down correction. Returns adjusted p-values in the order given."""
    out, highest = [0.0] * len(ps), 0.0
    for rank, i in enumerate(sorted(range(len(ps)), key=lambda i: ps[i])):
        highest = max(highest, min(1.0, (len(ps) - rank) * ps[i]))
        out[i] = highest
    return out


def per_seed(diffs):
    """{(stream, speed): {seed: difference}} -> one mean per seed, every cell counting the same."""
    seeds = sorted(next(iter(diffs.values())))
    return [mean(d[s] for d in diffs.values()) for s in seeds]


def families(correlation, risk):
    """The three questions, each as {(stream, speed): {seed: difference in points}}."""
    count = next(k for k in risk["runs"][0] if k.startswith("simple count"))
    groups, alerts, simple = defaultdict(dict), defaultdict(dict), defaultdict(dict)
    for r in correlation["runs"]:
        m = r["methods"]
        if m[FULL]["alerts"]:
            groups[r["stream"], r["speed"]][r["seed"]] = 100 * (m[FULL]["f1"] - m[IP_ONLY]["f1"])
    for r in risk["runs"]:
        stream, speed, seed = r["job"]
        alerts[stream, speed][seed] = 100 * (r["accumulated risk"]["found"] - r["alerts_alone"])
        simple[stream, speed][seed] = 100 * (r["accumulated risk"]["found"] - r[count]["found"])
    # A cell where only some seeds have alerts cannot be paired over all seeds
    groups = {c: d for c, d in groups.items() if len(d) == len(correlation["seeds"])}
    return {"RQ1: full engine minus grouping by source IP, BCubed F1": groups,
            "RQ2: accumulated risk minus alerts alone, attacks found": dict(alerts),
            "RQ2: accumulated risk minus the simple count, attacks found": dict(simple)}


def p_text(p):
    return "< 0.001" if p < 0.001 else f"{p:.3f}"


def test_report(fams):
    seeds = len(next(iter(next(iter(fams.values())).values())))
    out = ["# Significance tests (P8.3)", "",
           f"Exact two-sided sign-flip test, paired by seed ({seeds} seeds, so the smallest possible p is {2 / 2 ** seeds:.4f}). Differences in points with a 95% t interval.", "",
           "- **Event-level lab only.** The author wrote the attacks, the rules and the engine. The seeds change times, addresses, victims and ordinary traffic; the attacks stay the same. "
           "A small p therefore says that the difference is not chance *in this generator*. It says nothing about other attacks or a real bank.",
           "- The development campaigns are the ones the settings were chosen on; only the seeds are new.",
           "- The tests were planned after the intervals of P4 and P5 had been seen, so they confirm those results and are not independent of them.",
           "- *p, corrected*: Holm, over the three main tests, and in each detailed table over its rows.", "",
           "## Main tests", "", "One value per seed: the mean over all streams and speeds, each counting the same.", "",
           "| Question | Mean difference | p | p, corrected | Clear at 5%? |", "|---|---|---:|---:|---|"]
    data = {"main": {}, "cells": {}}
    main = {q: per_seed(d) for q, d in fams.items()}
    ps = [sign_flip(x) for x in main.values()]
    for (q, xs), p, c in zip(main.items(), ps, holm(ps)):
        out.append(f"| {q} | {difference(xs)} | {p_text(p)} | {p_text(c)} | {'yes' if c < 0.05 else 'no'} |")
        data["main"][q] = {"per_seed": xs, "p": p, "p_holm": c}
    for q, d in fams.items():
        out += ["", f"## {q}", "", "| Stream | Speed | Mean difference | p | p, corrected | Clear at 5%? |", "|---|---|---|---:|---:|---|"]
        order = [(s, sp) for s, sp in sorted(d, key=lambda c: (list(dict.fromkeys(k[0] for k in d)).index(c[0]), SPEEDS.index(c[1])))]
        xs = [[d[c][s] for s in sorted(d[c])] for c in order]
        ps = [sign_flip(x) for x in xs]
        for c, x, p, h in zip(order, xs, ps, holm(ps)):
            word = "no" if h >= 0.05 else "yes, better" if mean(x) > 0 else "yes, worse"
            out.append(f"| {c[0]} | {c[1]} | {difference(x)} | {p_text(p)} | {p_text(h)} | {word} |")
        data["cells"][q] = [{"cell": c, "mean": mean(x), "p": p, "p_holm": h} for c, x, p, h in zip(order, xs, ps, holm(ps))]
    return out, data


# ---------------------------------------------------------------- sweep and precision-recall
def sweep_one(args):
    """One limit on all replays. Precision and recall are about what the method adds to the alerts."""
    kind, limit, window, datas = args
    make = (lambda: Risk(replace(ACTIVE, ticket=limit, escalate=1e9, quarantine=1e9))) if kind == "risk" else (lambda: Count(window, limit))
    results = [run(make(), d) for d in datas]
    by = {id(d): r for d, r in zip(datas, results)}
    slow = [d for d in datas if d["job"][1] == "low-and-slow"]
    opened, false = sum(r["opened"] for r in results), sum(r["false"] for r in results)
    missed = sum(len(set(d["attacks"]) - set(d["alerted"])) for d in datas)
    added = sum(len(set(r["found"]) - set(d["alerted"])) for d, r in zip(datas, results))
    return {"kind": kind, "limit": limit, "found": cells(datas, lambda d: rate(d, by[id(d)])), "slow": cells(slow, lambda d: rate(d, by[id(d)])),
            "false": cells(datas, lambda d: by[id(d)]["false"]), "tickets": opened, "precision": 1 - false / opened if opened else None,
            "recall": added / missed if missed else None}


def sweep_report(rows, chosen, alone, slow_alone, missed):
    out = ["# Sweep of the ticket limit, and precision-recall (P8.3, P8.4)", "",
           f"Development campaigns, seeds {FINAL_SEEDS[0]} to {FINAL_SEEDS[-1]}, {len(STREAMS)} streams and 3 speeds, all with the same weight. Limits in use in bold; they were chosen on seeds 1 to 5 and **not** changed because of this sweep.", "",
           "- **Event-level lab only.** The author wrote the attacks, the rules and the engine.",
           f"- Alerts alone find {alone:.1%} of the attacks ({slow_alone:.1%} low-and-slow).",
           "- *Precision*: share of the extra tickets that belong to an attack. *Recall*: share of the attacks missed by the alerts "
           f"({missed} over all runs) that the tickets find. Both pooled over runs, so they have no interval.",
           "- The precision depends on how much ordinary traffic the lab makes. It is not the precision to expect in a bank.", "",
           "Charts: `p8_sweep.svg`, `p8_precision_recall.svg`."]
    for kind, title, now in (("risk", "Accumulated risk", chosen["ticket"]), ("count", f"Simple count in {chosen['count_window_hours']} h", chosen["count"])):
        out += ["", f"## {title}", "", "| Ticket at | Attacks found | Low-and-slow only | False tickets per run | Precision | Recall |", "|---:|---:|---:|---:|---:|---:|"]
        for r in (r for r in rows if r["kind"] == kind):
            b = "**" if r["limit"] == now else ""
            pr = "" if r["precision"] is None else f"{r['precision']:.1%}"
            out.append(f"| {b}{r['limit']}{b} | {r['found']:.1%} | {r['slow']:.1%} | {r['false']:.2f} | {pr} | {r['recall']:.1%} |")
    return out


# ---------------------------------------------------------------- charts
INK, MUTED, GRID, BLUE, ORANGE = "#191919", "#666666", "#e4e4e4", "#257de0", "#f47230"  # palette checked for colour blindness


def text(x, y, s, anchor="start", size=12, fill=MUTED, weight="normal"):
    return f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" fill="{fill}" font-weight="{weight}">{s}</text>'


def panel(left, top, width, height, title, xs, ys, series, x_name, percent, mark=None, base=()):
    """One small chart. series: [(label, colour, [(x, y)])]; mark: x of the setting in use; base: [(y, label)] drawn dashed."""
    (x0, x1, xt), (y0, y1, yt) = xs, ys
    px, py = lambda x: left + (x - x0) / (x1 - x0) * width, lambda y: top + height - (y - y0) / (y1 - y0) * height
    show = (lambda v: f"{100 * v:.0f}%") if percent else (lambda v: f"{v:g}")
    out = [text(left, top - 14, title, size=14, fill=INK, weight="600")]
    for v in yt:
        out += [f'<line x1="{left}" x2="{left + width}" y1="{py(v):.1f}" y2="{py(v):.1f}" stroke="{GRID}"/>', text(left - 8, py(v) + 4, show(v), "end")]
    out += [text(px(v), top + height + 18, f"{100 * v:.0f}%" if x1 <= 1 else f"{v:g}", "middle") for v in xt]
    out.append(text(left + width / 2, top + height + 38, x_name, "middle"))
    if mark is not None:
        out += [f'<line x1="{px(mark):.1f}" x2="{px(mark):.1f}" y1="{top}" y2="{top + height}" stroke="{MUTED}" stroke-dasharray="2 3"/>', text(px(mark) + 5, top + (height - 8 if percent else 12), "in use")]
    for v, label, dy in base:
        out += [f'<line x1="{left}" x2="{left + width}" y1="{py(v):.1f}" y2="{py(v):.1f}" stroke="{MUTED}" stroke-dasharray="6 4"/>', text(left + 6, py(v) + dy, label).replace("<text ", '<text paint-order="stroke" stroke="#ffffff" stroke-width="4" ')]
    for label, colour, points in series:
        out.append(f'<polyline fill="none" stroke="{colour}" stroke-width="2" stroke-linejoin="round" points="' + " ".join(f"{px(x):.1f},{py(y):.1f}" for x, y in points) + '"/>')
        out += [f'<circle cx="{px(x):.1f}" cy="{py(y):.1f}" r="4" fill="{colour}" stroke="#fff" stroke-width="1.5"><title>{label}: {x if x1 > 1 else show(x)}, {show(y) if percent else f"{y:.2f}"}</title></circle>' for x, y in points]
    return out


def legend(x, y, entries):
    out = []
    for label, colour in entries:
        out += [f'<line x1="{x}" x2="{x + 18}" y1="{y - 4}" y2="{y - 4}" stroke="{colour}" stroke-width="3"/>', text(x + 24, y, label)]
        x += 40 + 7 * len(label)
    return out


def svg(width, height, body, title):
    return "\n".join([f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" font-family="Segoe UI, Arial, sans-serif" role="img" aria-label="{title}">',
                      f'<rect width="{width}" height="{height}" fill="#ffffff"/>', *body, "</svg>"]) + "\n"


def sweep_chart(rows, chosen, alone, slow_alone):
    body = [text(60, 28, "What other ticket limits would have given", size=17, fill=INK, weight="600"), *legend(60, 52, (("all speeds", BLUE), ("low-and-slow only", ORANGE)))]
    low = min(r["slow"] for r in rows)
    y0 = min(0.5, int(min(low, slow_alone) * 10) / 10)
    top_false = max(1, int(max(r["false"] for r in rows)) + 1)
    for i, (kind, name, now) in enumerate((("risk", "Accumulated risk", chosen["ticket"]), ("count", "Simple count", chosen["count"]))):
        mine, top = [r for r in rows if r["kind"] == kind], 100 + i * 290
        lim = [r["limit"] for r in mine]
        ticks = (min(lim), max(lim), [v for v in lim if v % (40 if kind == "risk" else 2) == (0 if kind == "risk" else 1)])
        shares = (y0, 1.0, [round(y0 + 0.1 * k, 1) for k in range(int(round((1 - y0) * 10)) + 1)])
        x_name = "score that opens a ticket" if kind == "risk" else "alerts and weak signals that open a ticket"
        body += panel(60, top, 330, 190, f"{name}: attacks found", ticks, shares, [("all speeds", BLUE, [(r["limit"], r["found"]) for r in mine]), ("low-and-slow", ORANGE, [(r["limit"], r["slow"]) for r in mine])],
                      x_name, True, now, [(alone, "alerts alone, all speeds", -5), (slow_alone, "alerts alone, low-and-slow", -5)])
        step = max(1, round(top_false / 5))
        body += panel(470, top, 330, 190, f"{name}: false tickets per run", ticks, (0, top_false, range(0, top_false + 1, step)), [("all speeds", BLUE, [(r["limit"], r["false"]) for r in mine])], x_name, False, now)
    body.append(text(60, 672, "Event-level lab, development campaigns, seeds 11 to 20. The author wrote the attacks and the rules.", size=11))
    return svg(840, 690, body, "Attacks found and false tickets for each ticket limit")


def pr_chart(rows, chosen):
    lines = {k: [r for r in rows if r["kind"] == k and r["precision"] is not None] for k in ("risk", "count")}
    y0 = int(min(r["precision"] for rs in lines.values() for r in rs) * 5) / 5
    ys = (y0, 1.0, [round(y0 + 0.2 * k, 1) for k in range(int(round((1 - y0) * 5)) + 1)])
    series = [(n, c, [(r["recall"], r["precision"]) for r in lines[k]]) for k, n, c in (("risk", "accumulated risk", BLUE), ("count", "simple count", ORANGE))]
    left, top, width, height = 70, 100, 460, 320
    body = [text(70, 28, "Tickets for attacks that the alerts miss", size=17, fill=INK, weight="600"), *legend(70, 52, (("accumulated risk", BLUE), ("simple count", ORANGE)))]
    body += panel(left, top, width, height, "Precision", (0, 1.0, [0, 0.2, 0.4, 0.6, 0.8, 1.0]), ys, series, "Recall: share of the missed attacks that a ticket finds", True)
    for k, now, colour, dy in (("risk", chosen["ticket"], BLUE, -14), ("count", chosen["count"], ORANGE, 22)):
        r = next(r for r in lines[k] if r["limit"] == now)
        x, y = left + r["recall"] * width, top + height - (r["precision"] - y0) / (1 - y0) * height
        body += [f'<circle cx="{x:.1f}" cy="{y:.1f}" r="8" fill="none" stroke="{colour}" stroke-width="2"/>', text(x - 10, y + dy, f"in use: {now:g}", "end", fill=INK)]
    body.append(text(70, 484, "Event-level lab, development campaigns, seeds 11 to 20, all runs pooled.", size=11))
    return svg(580, 500, body, "Precision and recall of the extra tickets")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    read = lambda n: json.loads((RESULTS / n).read_text(encoding="utf-8"))
    lines, tests = test_report(families(read("correlation.json"), read("risk.json")))
    chosen = read("risk_tuning.json")["chosen"]
    jobs = [(s, sp, seed) for s in STREAMS for sp in SPEEDS for seed in FINAL_SEEDS]
    with ProcessPoolExecutor(a.workers, mp_context=mp.get_context("spawn")) as pool:
        datas = list(pool.map(risk_eval.replay, jobs))
        rows = list(pool.map(sweep_one, [("risk", t, None, datas) for t in TICKETS] + [("count", n, chosen["count_window_hours"], datas) for n in COUNTS]))
    alone, slow_alone = cells(datas, rate), cells([d for d in datas if d["job"][1] == "low-and-slow"], rate)
    missed = sum(len(set(d["attacks"]) - set(d["alerted"])) for d in datas)
    sweep = sweep_report(rows, chosen, alone, slow_alone, missed)
    meta = {"git_sha": git_sha(), "seeds": list(FINAL_SEEDS)}
    for name, md, data in (("p8_significance", lines, tests), ("p8_sweep", sweep, {"chosen": chosen, "alerts_alone": alone, "alerts_alone_slow": slow_alone, "rows": rows})):
        (RESULTS / f"{name}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
        (RESULTS / f"{name}.json").write_text(json.dumps({**meta, **data}, indent=1) + "\n", encoding="utf-8")
    (CHARTS / "p8_sweep.svg").write_text(sweep_chart(rows, chosen, alone, slow_alone), encoding="utf-8")
    (CHARTS / "p8_precision_recall.svg").write_text(pr_chart(rows, chosen), encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines + [""] + sweep))


if __name__ == "__main__":
    main()
