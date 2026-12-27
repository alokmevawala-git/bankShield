"""P8.7: do the additions for banking (version 2 of the correlation rules) group alerts better than version 1?

  backend\\.venv-win\\Scripts\\python -m lab.correlation_v2 develop         seeds 1 to 5: each addition on its own, and version 2 without it
  backend\\.venv-win\\Scripts\\python -m lab.correlation_v2 final --final   seeds 31 to 40: both versions on new attacks. One run, after version 2 is frozen

Every method groups the same alerts. Measures: improvement/CORRELATION_DESIGN.md.
"""
import argparse
import json
import sys
from pathlib import Path
from statistics import mean

from lab import adaptive, holdout
from lab.actors import load_scenario
from lab.correlation_eval import METHODS, STREAMS, difference, group, share_addresses
from lab.generate import build_stream
from lab.labels import git_sha
from lab.multiseed import SPEEDS, in_batches
from lab.p8_eval import share
from lab.risk_eval import RESULTS, code_version

DEV = Path(__file__).resolve().parent / "dev_v2"
IP, V1, V2, NEW = "same source IP", "version 1", "version 2", "new attacks"
SAME = "no adaptation"  # nearly the same attacks as in "normal load", so it is left out
NAMES = [*STREAMS, "bank cases", *(n for n in adaptive.STRATEGIES if n != SAME)]
CHANGES = {"split_owner": True, "victims_apart": True, "spray_overlap": 2, "follow_money": True, "use_tactic_order": False}
LABELS = {"split_owner": "owner and intruder apart", "victims_apart": "paying victims do not connect cases", "spray_overlap": "one spray from many addresses",
          "follow_money": "follow the money", "use_tactic_order": "step order only shown"}


def develop_methods():
    off = {"split_owner": False, "victims_apart": False, "spray_overlap": 0, "follow_money": False, "use_tactic_order": True}
    out = {IP: METHODS[IP], V1: {}, V2: CHANGES}
    out |= {f"version 1 + {LABELS[k]}": {k: v} for k, v in CHANGES.items()}
    out |= {f"version 2 without {LABELS[k]}": {**CHANGES, k: v} for k, v in off.items()}
    return out | {f"version 2, {k} shared victims": {**CHANGES, "spray_overlap": k} for k in (1, 3)}


def final_methods():
    from dataclasses import asdict

    from app.correlation.config import V1 as ONE, V2 as TWO
    return {IP: METHODS[IP], V1: asdict(ONE), V2: asdict(TWO)}


def one(job):
    name, speed, seed, methods = job
    if name == NEW:
        campaigns, copies = holdout.v2_attacks(), 1
    elif name == "bank cases":
        campaigns, copies = [load_scenario(p) for p in sorted(DEV.glob("*.yaml"))], 1
    else:
        campaigns, copies = STREAMS.get(name) or (adaptive.attacks(name), 1)
    events, labels = build_stream(campaigns, speed, seed, instances=copies)
    if name == "shared addresses":
        events = share_addresses(events)
    return name, speed, seed, group(events, labels, methods)


def columns(rows, names):
    """(stream, speed) -> results per seed. Columns without any alert say nothing about grouping."""
    found = {(n, sp): [r for n2, sp2, _, r in rows if (n2, sp2) == (n, sp)] for n in names for sp in SPEEDS}
    return {k: rs for k, rs in found.items() if any(r[V1]["alerts"] for r in rs)}


def develop_report(rows, methods):
    cols = columns(rows, NAMES)
    f1 = {m: {k: mean(r[m]["f1"] for r in rs) for k, rs in cols.items()} for m in methods}
    out = ["# Correlation rules, version 2: choosing the additions (P8.7)", "",
           "- **Event-level lab only.** The author wrote the attacks and the rules. All attacks here are development attacks, also those of P8.2, whose results led to version 2. Seeds 1 to 5.",
           "- The new held-out attacks were written before version 2 was designed and were not run here.",
           "- *Mean*: BCubed F1 over all streams and speeds, each counting the same. *Best* and *worst*: largest change against version 1 in one stream and speed, in points.", "",
           "| Method | Mean F1 | Against version 1 | Best | Worst | Incidents mixing attacks, per run |", "|---|---:|---:|---|---|---:|"]
    for m in methods:
        d = {k: 100 * (f1[m][k] - f1[V1][k]) for k in cols}
        hi, lo = max(d, key=d.get), min(d, key=d.get)
        out.append(f"| {m} | {100 * mean(f1[m].values()):.1f}% | {mean(d.values()):+.1f} | {d[hi]:+.1f} ({', '.join(hi)}) | {d[lo]:+.1f} ({', '.join(lo)}) | {mean(r[m]['mixed'] for rs in cols.values() for r in rs):.2f} |")
    out += ["", "## Per stream", "", "BCubed F1, mean over seeds.", "", f"| Stream | Speed | {IP} | {V1} | {V2} |", "|---|---|---:|---:|---:|"]
    return out + [f"| {n} | {sp} | " + " | ".join(f"{100 * f1[m][n, sp]:.1f}%" for m in (IP, V1, V2)) + " |" for n, sp in cols]


def final_report(rows):
    from eval.significance import holm, sign_flip
    out = ["# Correlation rules: version 1 against version 2 (P8.7)", "",
           "- **Event-level lab only**, and a weak hold-out: the same author wrote the attacks and the rules, and knew the weak points of version 1 when writing them.",
           "- The new attacks H1 to H6 (`lab/held_out_v2`) were written and committed before version 2 was designed. Run once, after version 2 was frozen.",
           "- The known attacks are those that version 2 was developed on; only the seeds are new. They show that nothing got worse, not how version 2 does on unknown attacks.",
           "- Version 1 is the version of the final evaluation (P8.6). Those results are unchanged.",
           "- Differences in points of BCubed F1, paired by seed, with a 95% t interval. p: exact two-sided sign-flip test over seeds, corrected with Holm over the four tests."]
    tests, cells = [], {}
    for title, names in ((NEW, [NEW]), ("known attacks, new seeds", NAMES)):
        cols = columns(rows, names)
        cells |= cols
        for other in (V1, IP):
            d = [100 * mean(rs[i][V2]["f1"] - rs[i][other]["f1"] for rs in cols.values()) for i in range(len(next(iter(cols.values()))))]
            tests.append((title, other, d, sign_flip(d)))
    out += ["", "## Main tests", "", "One value per seed: the mean over all streams and speeds.", "", "| Attacks | Version 2 minus | Difference | p, corrected |", "|---|---|---|---:|"]
    out += [f"| {t} | {o} | {difference(d)} | {p:.3f} |" for (t, o, d, _), p in zip(tests, holm([x[3] for x in tests]))]
    out += ["", "## Per stream", "", f"| Stream | Speed | Alerts | {IP} | {V1} | {V2} | Version 2 minus 1 | Incidents, 1 and 2 | Mixing attacks, 1 and 2 |", "|---|---|---:|---|---|---|---|---:|---:|"]
    for (n, sp), rs in cells.items():
        out.append(f"| {n} | {sp} | {mean(r[V1]['alerts'] for r in rs):.1f} | " + " | ".join(share([r[m]["f1"] for r in rs]) for m in (IP, V1, V2))
                   + f" | {difference([100 * (r[V2]['f1'] - r[V1]['f1']) for r in rs])} | " + " | ".join(", ".join(f"{mean(r[m][k] for r in rs):.1f}" for m in (V1, V2)) for k in ("incidents", "mixed")) + " |")
    out += ["", "## Each new attack", "", "Share of an attack's alerts in its largest incident, and the number of incidents it is spread over: version 1, version 2.", "", "| Attack | Speed | Alerts | In the largest incident | Incidents |", "|---|---|---:|---|---|"]
    for sp in SPEEDS:
        rs = [r for n, s, _, r in rows if (n, s) == (NEW, sp)]
        for c in sorted({a["campaign"] for r in rs for a in r[V1]["attacks"]}):
            a = {m: [x for r in rs for x in r[m]["attacks"] if x["campaign"] == c] for m in (V1, V2)}
            out.append(f"| {c} | {sp} | {mean(x['alerts'] for x in a[V1]):.1f} | " + ", ".join(f"{mean(x['in_best'] for x in a[m]):.0%}" for m in (V1, V2)) + " | " + ", ".join(f"{mean(x['incidents'] for x in a[m]):.1f}" for m in (V1, V2)) + " |")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["develop", "final"])
    ap.add_argument("--final", action="store_true", help="needed for the new attacks")
    ap.add_argument("--workers", type=int, default=10)
    a = ap.parse_args()
    if a.mode == "final" and not a.final:
        raise SystemExit("The new attacks are held out. Pass --final only for the one final run.")
    names, seeds, methods = ([NEW, *NAMES], range(31, 41), final_methods()) if a.mode == "final" else (NAMES, range(1, 6), develop_methods())
    rows = in_batches(one, [(n, sp, s, methods) for n in sorted(names, key=lambda n: n != "crowded") for sp in reversed(SPEEDS) for s in seeds], a.workers)
    lines = final_report(rows) if a.mode == "final" else develop_report(rows, methods)
    lines += ["", f"Code version `{code_version()}`, seeds {seeds[0]} to {seeds[-1]}."]
    name = f"p8_correlation_v2_{a.mode}"
    (RESULTS / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (RESULTS / f"{name}.json").write_text(json.dumps({"git_sha": git_sha(), "code": code_version(), "seeds": list(seeds), "methods": methods, "rows": rows}) + "\n", encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
