"""Alert grouping on attacks that other people recorded: AIT-ADS (G69). Design and frozen plan: improvement/AIT_ADS_FIT.md.

  backend/.venv-win/Scripts/python -I eval/ait_ads_eval.py settings        compare settings on the two development scenarios, with fast()
  backend/.venv-win/Scripts/python -I eval/ait_ads_eval.py develop         all methods on the two development scenarios, with the real engine
  backend/.venv-win/Scripts/python -I eval/ait_ads_eval.py final --final   the six unseen scenarios. One run, after the plan is frozen

*Overlap* puts several recordings onto the same days, moved by whole days so that the daily rhythm stays, as if one team watched all these networks.
"""
import argparse
import gc
import ipaddress
import json
import multiprocessing as mp
import pickle
import sys
import time
import zipfile
from bisect import bisect_left
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "backend"), str(ROOT)]
import ait_ads_fit as fit  # noqa: E402

DEVELOP = ("russellmitchell", "shaw")
UNSEEN = ("fox", "harrison", "santos", "wardbeck", "wheeler", "wilson")
OVERLAP = "overlap"
CACHE = ROOT / "eval" / "external" / "raw" / "ait_ads_cache"
RESULTS = ROOT / "eval" / "results"
DAY = 86400


# ---------------------------------------------------------------- data
def prepared(scenario):
    """The alerts of one scenario with labels, repeats joined. Kept in the git-ignored data folder."""
    path = CACHE / f"{scenario}.pkl"
    if not path.exists():
        with zipfile.ZipFile(fit.RAW / "ait_ads.zip") as z:
            rows = fit.read(z, scenario)
        fit.label(rows, scenario, fit.windows()[scenario])
        CACHE.mkdir(exist_ok=True)
        path.write_bytes(pickle.dumps([{**r, "attack": scenario} for r in fit.without_repeats(rows)]))
    return pickle.loads(path.read_bytes())  # our own cache file  # nosec B301


def overlap(scenarios):
    """All scenarios in one stream. Moved by whole days, so that the first attack step falls on the same day everywhere."""
    out, day0, owner = [], None, {}
    for s in scenarios:
        rows = prepared(s)
        day = min(start for _, start, _ in fit.windows()[s]) // DAY
        day0 = day if day0 is None else day0
        for r in rows:
            if owner.setdefault(r["host"], s) != s:
                raise SystemExit(f"{r['host']} is a machine in two scenarios")  # would join attacks that have nothing in common
            out.append({**r, "time": r["time"] + (day0 - day) * DAY})
    return sorted(out, key=lambda r: r["time"])


def stream(name, scenarios):
    return overlap(scenarios) if name == OVERLAP else prepared(name)


# ---------------------------------------------------------------- the same grouping without a database, to compare settings quickly
def address(text):
    try:
        return str(ipaddress.ip_address(str(text)))
    except ValueError:
        return None


def fast(rows, window, routine, peers=False):
    """What the engine does with version 2 and `machines` on. Every link there is strong and nothing depends on the order of steps, so an incident is a
    connected component. `peers`: a source address counts as that machine too; it made things worse, so the engine cannot do it. test_ait_ads.py compares
    this with the engine."""
    parent = list(range(len(rows)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen, logins, home, failed, last = defaultdict(list), defaultdict(list), {}, defaultdict(list), {}
    for i, r in enumerate(rows):
        t, host, ip, user, rule = r["time"], r["host"].casefold(), address(r["raw_ip"]), (r["raw_user"] or "").strip().casefold() or None, r["rule"][:100]
        success, failure = "authentication_success" in r["groups"], "authentication_failed" in r["groups"] and "authentication_success" not in r["groups"]
        hosts = {host} | ({ip} if ip and peers else set())
        is_routine = bool(routine) and len(seen[host, rule]) - bisect_left(seen[host, rule], t - DAY) >= routine
        for h in hosts:
            seen[h, rule].append(t)
        keys = [("routine", host, rule)] if is_routine else []
        if user:
            if success:
                logins[ip].append((t, user))
            if failure:
                failed[r["raw_user"]].append(t)
            else:
                home.setdefault(user, ip or "")
        if not is_routine:
            keys += [("host", h) for h in hosts]
            if ip and len({u for when, u in logins[ip] if when >= t - DAY}) < 5:
                keys.append(("ip", ip))
            targeted = failure and user and sum(when >= t - 120 for when in failed[r["raw_user"]]) >= 5
            if user and (not failure or targeted):
                keys.append(("identity", user, home.get(user, ip or "") == (ip or "")))
        for k in keys:
            if k in last and t - rows[last[k]]["time"] <= window * 3600:
                parent[root(i)] = root(last[k])
            last[k] = i
    return [root(i) for i in range(len(rows))]


# ---------------------------------------------------------------- measures
def measure(rows, cluster):
    """Per attack: fit.score, where alerts of the other attacks count as wrong like ordinary ones."""
    out = {}
    for attack in dict.fromkeys(r["attack"] for r in rows):
        mine = [{**r, "step": r["step"] if r["attack"] == attack else None, "unknown": r["unknown"]} for r in rows]
        out[attack] = fit.score(mine, cluster)
    return out


def routine_flags(rows, limit):
    seen, out = defaultdict(list), []
    for r in rows:
        times = seen[r["host"], r["rule"]]
        out.append(len(times) - bisect_left(times, r["time"] - DAY) >= limit)
        times.append(r["time"])
    return out


def simple(rows, key, gap, routine=0):
    """fit.silence, optionally with routine alerts kept apart by machine and rule, as our option does."""
    flags = routine_flags(rows, routine) if routine else [False] * len(rows)
    return fit.silence([{**r, "key": ("routine", r["host"], r["rule"]) if f else key(r)} for r, f in zip(rows, flags)], lambda r: r["key"], gap)


ALL, HOST, IP = (lambda r: "all"), (lambda r: r["host"]), (lambda r: r["raw_ip"])
TIME, MACHINE, ADDRESS = "time only, 15 min", "same machine, 1 h", "same address, 1 h"
SIMPLE = {"one incident per alert": lambda rows: list(range(len(rows))), TIME: lambda rows: simple(rows, ALL, 900), MACHINE: lambda rows: simple(rows, HOST, 3600),
          ADDRESS: lambda rows: simple(rows, IP, 3600), TIME + ", routine apart": lambda rows: simple(rows, ALL, 900, 5),
          MACHINE + ", routine apart": lambda rows: simple(rows, HOST, 3600, 5)}
OLD1, OLD2, NEW1, NEW2 = "version 1", "version 2", "version 1 + machines", "version 2 + machines"




def settings(_):
    jobs = [(s, w, k, p) for s in (*DEVELOP, OVERLAP) for w in (0.25, 0.5, 1, 2, 4, 8) for k in (0, 3, 5, 10, 20, 40) for p in (True, False)]
    with ProcessPoolExecutor(6, mp_context=mp.get_context("spawn")) as pool:
        found = dict(pool.map(setting, jobs))
    print("| Window (h) | Routine from | Machine as address | russellmitchell | shaw | both at once | mean | incidents (both at once) |\n|---|" + "---:|" * 7)
    table = []
    for w, k, p in dict.fromkeys(j[1:] for j in jobs):
        a, b, c = (found[s, w, k, p] for s in (*DEVELOP, OVERLAP))
        f = [a["russellmitchell"]["f1"], b["shaw"]["f1"], (c["russellmitchell"]["f1"] + c["shaw"]["f1"]) / 2]
        table.append((sum(f) / 3, w, k, p, *f, c["shaw"]["incidents"]))
    for m, w, k, p, x, y, z, n in sorted(table, reverse=True):
        print(f"| {w} | {k or 'never'} | {'yes' if p else 'no'} | {x:.1%} | {y:.1%} | {z:.1%} | {m:.1%} | {n:,} |")


def setting(job):
    s, w, k, p = job
    rows = stream(s, DEVELOP)
    return job, measure(rows, fast(rows, w, k, peers=p))


def one(job):
    """One method on one stream: (stream, method, results per attack, seconds)."""
    name, scenarios, method = job
    rows, start = stream(name, scenarios), time.perf_counter()
    if method in SIMPLE:
        cluster = SIMPLE[method](rows)
    else:
        from app.correlation.config import chosen
        gc.disable()
        cluster = fit.engine(rows, True, chosen(1 if method in (OLD1, NEW1) else 2, method in (NEW1, NEW2)))
    return name, method, measure(rows, cluster), round(time.perf_counter() - start)


def compare(scenarios, out, workers, resume=False):
    """resume: keep the results that an interrupted run saved, and compute only the missing ones."""
    start, found = time.time(), json.loads(out.read_text(encoding="utf-8")) if resume and out.exists() else {}
    for s in scenarios:
        prepared(s)
    # The slowest first
    jobs = [(n, scenarios, m) for n in (OVERLAP, *scenarios) for m in (OLD1, NEW1, OLD2, NEW2, *SIMPLE) if f"{n} | {m}" not in found]
    with ProcessPoolExecutor(workers, mp_context=mp.get_context("spawn")) as pool:
        for job in as_completed([pool.submit(one, j) for j in jobs]):
            name, method, result, seconds = job.result()
            found[f"{name} | {method}"] = {"attacks": result, "seconds": seconds}
            f1 = sum(r["f1"] for r in result.values()) / len(result)
            print(f"{time.time() - start:5.0f} s  {name:16} {method:34} F1 {f1:.1%}  incidents {next(iter(result.values()))['incidents']:>7,}  {seconds} s", flush=True)
            out.write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
    return found


def paired(found, scenarios, where, method, other):
    """F1 of `method` minus `other` in points, one value per attack."""
    f1 = lambda m, s: found[f"{OVERLAP if where == OVERLAP else s} | {m}"]["attacks"][s]["f1"]
    return [100 * (f1(method, s) - f1(other, s)) for s in scenarios]


def report(found, scenarios):
    from eval.significance import sign_flip
    from lab.correlation_eval import difference
    methods, out = [*SIMPLE, OLD1, OLD2, NEW1, NEW2], []
    main = paired(found, scenarios, "alone", NEW2, MACHINE)
    out += ["## Main test", "", f"{NEW2} minus {MACHINE}, each recording alone: **{difference(main)} points of F1**, exact paired sign-flip test p = {sign_flip(main):.3f} "
            f"({len(main)} pairs, so the smallest possible p is {2 / 2 ** len(main):.3f}). Per attack: " + ", ".join(f"{s} {d:+.1f}" for s, d in zip(scenarios, main)) + "."]
    for where, title in (("alone", "Each recording alone"), (OVERLAP, "All recordings on the same days")):
        out += ["", f"## {title}", "", "Means over the attacks.", "", f"| Method | F1 | Precision | Recall | Attack steps in the best incident | Ordinary and foreign alerts in it | Incidents{' per recording' if where == 'alone' else ''} | {NEW2} minus this, F1 |",
                "|---|---:|---:|---:|---:|---:|---:|---|"]
        complete = f"{OVERLAP if where == OVERLAP else scenarios[0]} | {NEW2}" in found
        ran = [m for m in methods if where != OVERLAP or f"{OVERLAP} | {m}" in found]
        if len(ran) < len(methods):
            out.insert(len(out) - 2, "**Not run:** " + ", ".join(m for m in methods if m not in ran) + ". Reason: `improvement/AIT_ADS_FIT.md`.\n")
        for m in ran:
            rs = [found[f"{OVERLAP if where == OVERLAP else s} | {m}"]["attacks"][s] for s in scenarios]
            mean = lambda k: sum(r[k] for r in rs) / len(rs)
            steps = sum(int(r["phases"].split()[0]) for r in rs) / sum(int(r["phases"].split()[-1]) for r in rs)
            d = "" if m == NEW2 or not complete else difference(paired(found, scenarios, where, NEW2, m))
            out.append(f"| {m} | {mean('f1'):.1%} | {mean('precision'):.1%} | {mean('recall'):.1%} | {steps:.0%} | {mean('best_ordinary'):,.0f} of {mean('best_size'):,.0f} | {mean('incidents'):,.0f} | {d} |")
        out += ["", "F1 per attack:", "", "| Method | " + " | ".join(scenarios) + " |", "|---|" + "---:|" * len(scenarios)]
        out += [f"| {m} | " + " | ".join(f"{found[f'{OVERLAP if where == OVERLAP else s} | {m}']['attacks'][s]['f1']:.1%}" for s in scenarios) + " |" for m in ran]
    return "\n".join(out)


def final(workers, saved_only):
    from lab.labels import git_sha
    target = RESULTS / "ait_ads_final.json"
    if target.exists():
        raise SystemExit("The final run was done already. It is not repeated.")
    if saved_only:
        found = json.loads((CACHE / "final.json").read_text(encoding="utf-8"))
    else:
        found = compare(UNSEEN, CACHE / "final.json", workers, resume=True)
    target.write_text(json.dumps({"git_sha": git_sha(), "scenarios": UNSEEN, "results": found}, indent=1) + "\n", encoding="utf-8")
    text = report(found, UNSEEN)
    (RESULTS / "ait_ads_final.md").write_text(HEAD + text + "\n", encoding="utf-8")
    print(text)


HEAD = """# Alert grouping on recorded attacks by other people: AIT-ADS, six unseen scenarios

- Data: Landauer et al. 2024, arXiv 2308.12627, CC BY 4.0. Plan, frozen before this run: `improvement/AIT_ADS_FIT.md`. One run, nothing was tuned afterwards.
- BCubed over the labelled attack alerts, each attack step counting the same. Intervals: 95% t interval over the attacks.
- The six attacks follow one plan, so they are not six independent proofs. A company network, not a bank. Not event-level lab data: these alerts come from real tools in a simulated network.
- "Routine apart", "+ machines": a rule that fired 5 times on a machine within 24 h is routine there.

"""


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["settings", "develop", "final"])
    ap.add_argument("--final", action="store_true", help="needed for the unseen scenarios")
    ap.add_argument("--saved-only", action="store_true", help="final: write the report from the saved results, compute nothing")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    if a.mode == "settings":
        settings(a)
    elif a.mode == "develop":
        print(report(compare(DEVELOP, CACHE / "develop.json", a.workers), DEVELOP))
    elif not a.final:
        raise SystemExit("The six scenarios are unseen. Pass --final only for the one final run.")
    else:
        final(a.workers, a.saved_only)
