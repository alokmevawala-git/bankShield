"""P8.2 and P8.6: how do the frozen rules, correlation and risk do on attacks they were not made for?

  backend\\.venv-win\\Scripts\\python -m lab.p8_eval adaptive            attackers who adapt (lab/adaptive.py)
  backend\\.venv-win\\Scripts\\python -m lab.p8_eval held-out --final    C2 and C4. One run, after everything is frozen

Same measures as lab/risk_eval.py and lab/correlation_eval.py. The settings are the ones in use; nothing is chosen here.
"""
import argparse
import json
import multiprocessing as mp
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from statistics import mean

from lab import adaptive, holdout
from lab.correlation_eval import FULL, METHODS, attack_key, difference, group
from lab.generate import build_stream
from lab.labels import git_sha
from lab.multiseed import SPEEDS, t_interval, wilson
from lab.risk_eval import RESULTS, Count, Risk, code_version, evidence, run

SEEDS = range(21, 31)  # not used for tuning (1 to 5) or for the comparison in P4 and P5 (11 to 20)
ALERTS, COUNT, RISK = "alerts alone", "simple count", "accumulated risk"


def stream(name, speed, seed):
    if name == "held-out":
        holdout.verify_frozen()
        return build_stream(list(holdout.HELD_OUT), speed, seed)
    return build_stream(adaptive.attacks(name), speed, seed)


def one(job):
    """One stream through the engine, and through the grouping methods."""
    kind, name, speed, seed, setting = job
    events, labels = stream(name, speed, seed)
    if kind == "groups":
        methods = {n: METHODS[n] for n in ("same source IP", "without tactic order", FULL)}
        return kind, name, speed, seed, group(events, labels, methods)
    data = evidence((name, speed, seed), events, labels)
    risk, count = run(Risk(), data), run(Count(*setting), data)
    if risk["opened"] != data["engine_tickets"] or set(risk["blocked"]) != data["engine_blocked"]:
        raise RuntimeError(f"The evaluation does not match the engine in {job}")
    sizes = defaultdict(int)
    for e in events:
        if labels[e["lab_id"]]["attack"]:
            sizes[attack_key(labels[e["lab_id"]])[0]] += 1
    alerted = {i[1]: i[2] for i in data["items"] if i[7] is not None}
    attacks = {}
    for who in data["attacks"]:
        first = [t for t in (data["alerted"].get(who), risk["found"].get(who)) if t]
        attacks[who[0]] = {ALERTS: who in data["alerted"], COUNT: who in data["alerted"] or who in count["found"], RISK: bool(first),
                           "events": sizes[who[0]], "events_with_evidence": sum(w == who for w in alerted.values()),
                           "hours_to_first": (min(first) - data["attacks"][who]).total_seconds() / 3600 if first else None}
    return kind, name, speed, seed, {"attacks": attacks, "false_alerts": data["false_alerts"], "false_tickets": risk["false"],
                                     "false_tickets_count": count["false"], "wrongful": risk["wrongful"], "blocked": len(risk["blocked"])}


def share(values):
    t = t_interval(values)
    return f"{100 * t['mean']:.1f}%" + (f" ({100 * t['ci95'][0]:.1f} to {100 * t['ci95'][1]:.1f})" if t["ci95"] else "")


def report(rows, names, seeds):
    risk = {(n, sp, s): r for k, n, sp, s, r in rows if k == "risk"}
    groups = {(n, sp, s): r for k, n, sp, s, r in rows if k == "groups"}

    def rates(n, sp, method, who=None):
        return [mean(a[method] for c, a in risk[n, sp, s]["attacks"].items() if who in (None, c)) for s in seeds]
    out = ["## Attacks found", "", "Mean share of the attacks in a run that are found, with a 95% t interval over runs. *Gain*: accumulated risk minus alerts alone, in points, paired by run.", "",
           "| Stream | Speed | Alerts alone | + simple count | + accumulated risk | Gain |", "|---|---|---|---|---|---|"]
    for n in names:
        for sp in SPEEDS:
            a, c, r = (rates(n, sp, m) for m in (ALERTS, COUNT, RISK))
            out.append(f"| {n} | {sp} | {share(a)} | {share(c)} | {share(r)} | {difference([100 * (x - y) for x, y in zip(r, a)])} |")
    out += ["", "## Per attack", "", f"Runs in which the attack was found, of {len(seeds)}: alerts alone, then with accumulated risk. In brackets the 95% Wilson interval of the second number.", ""]
    who = sorted({c for r in risk.values() for c in r["attacks"]})
    out += ["| Stream | Speed | " + " | ".join(who) + " |", "|---|---|" + "---|" * len(who)]
    for n in names:
        for sp in SPEEDS:
            cols = []
            for c in who:
                a, r = (sum(risk[n, sp, s]["attacks"][c][m] for s in seeds) for m in (ALERTS, RISK))
                lo, hi = wilson(r, len(seeds))
                cols.append(f"{a}, {r} ({lo:.0%} to {hi:.0%})")
            out.append(f"| {n} | {sp} | " + " | ".join(cols) + " |")
    out += ["", "## Cost per run", "", "| Stream | Speed | False alerts | False tickets, count | False tickets, accumulated risk | Addresses blocked | Of these wrongly |", "|---|---|---:|---:|---:|---:|---:|"]
    for n in names:
        for sp in SPEEDS:
            m = lambda k: f"{mean(risk[n, sp, s][k] for s in seeds):.1f}"
            out.append(f"| {n} | {sp} | {m('false_alerts')} | {m('false_tickets_count')} | {m('false_tickets')} | {m('blocked')} | {m('wrongful')} |")
    out += ["", "## Grouping", "", "BCubed F1 of the alerts, and what the best incident of an attack holds. *Minus*: full engine minus the simpler method, F1 in points, paired by run. "
            "None of the intervals is corrected for the number of comparisons.", "",
            "| Stream | Speed | Alerts | Incidents | F1, same source IP | F1, full engine | Minus same source IP | Minus engine without tactic order | Alerts in the best incident |", "|---|---|---:|---:|---|---|---|---|---:|"]
    for n in names:
        for sp in SPEEDS:
            rs = [groups[n, sp, s] for s in seeds]
            if not any(r[FULL]["alerts"] for r in rs):
                out.append(f"| {n} | {sp} | 0 | no alerts, so nothing to group | | | | | |")
                continue
            best = [a["in_best"] for r in rs for a in r[FULL]["attacks"]]
            minus = [difference([100 * (r[FULL]["f1"] - r[o]["f1"]) for r in rs]) for o in ("same source IP", "without tactic order")]
            out.append(f"| {n} | {sp} | {mean(r[FULL]['alerts'] for r in rs):.1f} | {mean(r[FULL]['incidents'] for r in rs):.1f} | {share([r['same source IP']['f1'] for r in rs])} | "
                       f"{share([r[FULL]['f1'] for r in rs])} | {minus[0]} | {minus[1]} | {f'{mean(best):.0%}' if best else ''} |")
    return out


HEADS = {
    "adaptive": ["# Attackers who adapt (P8.2)", "",
                 "- **Event-level lab only.** The author wrote these attacks, the rules and the engine. The attacker knows every limit exactly, which is the hardest case.",
                 "- The attacks were written after the rules and limits were frozen, and nothing was changed because of these results.",
                 "- A1 account takeover, A2 password spraying, A3 insider, A4 structuring and mules, A5 web attack. *Payloads* change A5 and hide the name of the scanner; *reversed order* changes A1 and A5. The other attacks of those streams are as before.",
                 "- The three speeds are the attacker's choice to slow down: 1, 24 and 720 times slower.",
                 "- An attack counts as found when at least one alert or ticket belongs to it. That does not mean that every step was seen."],
    "held-out": ["# Held-out campaigns (P8.6)", "",
                 "- **Event-level lab only**, and a weak hold-out: the author wrote C2 (web attack) and C4 (structuring) and had seen how the first rules did on them. No rule, window or limit was chosen on them.",
                 "- Run once, after everything was frozen. The settings were not changed afterwards.",
                 "- An attack counts as found when at least one alert or ticket belongs to it."],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=list(HEADS))
    ap.add_argument("--final", action="store_true", help="needed for the held-out campaigns")
    ap.add_argument("--workers", type=int, default=10)
    a = ap.parse_args()
    if a.mode == "held-out" and not a.final:
        raise SystemExit("C2 and C4 are held out. Pass --final only for the one final run.")
    names = ["held-out"] if a.mode == "held-out" else list(adaptive.STRATEGIES)
    chosen = json.loads((RESULTS / "risk_tuning.json").read_text(encoding="utf-8"))["chosen"]
    setting = (chosen["count_window_hours"], chosen["count"])
    jobs = [(k, n, sp, s, setting) for k in ("risk", "groups") for n in names for sp in reversed(SPEEDS) for s in SEEDS]
    with ProcessPoolExecutor(a.workers, mp_context=mp.get_context("spawn"), max_tasks_per_child=12) as pool:
        rows = list(pool.map(one, jobs))
    head = HEADS[a.mode] + [f"- Seeds {SEEDS[0]} to {SEEDS[-1]}, used for nothing else. Simple count: {setting[1]} in {setting[0]} h. Code version `{code_version()}`.", ""]
    name = a.mode.replace("-", "_")
    lines = head + report(rows, names, list(SEEDS))
    (RESULTS / f"p8_{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (RESULTS / f"p8_{name}.json").write_text(json.dumps({"git_sha": git_sha(), "code": code_version(), "seeds": list(SEEDS), "rows": rows}) + "\n", encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
