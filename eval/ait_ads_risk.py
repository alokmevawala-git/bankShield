"""Which alerts should be looked at first? Risk that builds up against a published method, on AIT-ADS. Design and plan: improvement/AIT_ADS_RISK.md.

  backend/.venv-win/Scripts/python -I eval/ait_ads_risk.py reproduce       our copy of the published method against the numbers in the paper
  backend/.venv-win/Scripts/python -I eval/ait_ads_risk.py settings        compare our settings on the two development scenarios
  backend/.venv-win/Scripts/python -I eval/ait_ads_risk.py develop         all methods on the two development scenarios, ours in the real engine
  backend/.venv-win/Scripts/python -I eval/ait_ads_risk.py final --final   the six other scenarios. One run, after the plan is frozen

Published method: Uetz et al., "Can Risk-Based Alerting Mitigate Cybersecurity Alert Fatigue?", arXiv 2609.02465. Written from the formulas in the
paper and in the authors' repository (962012d09b/cats, commit 628cf48); no code was taken over.
"""
import argparse
import gc
import json
import multiprocessing as mp
import pickle
import sys
import time
import zipfile
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from itertools import accumulate
from math import exp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "eval"), str(ROOT / "backend"), str(ROOT)]
import ait_ads_fit as fit  # noqa: E402
from ait_ads_eval import DEVELOP, RESULTS, UNSEEN, routine_flags  # noqa: E402

CACHE = ROOT / "eval" / "external" / "raw" / "ait_ads_cache" / "risk"
MINUTE, HOUR, DAY = 60, 3600, 86400
# Average weights in the paper: rule level, accumulation 1 min, variety 1 h, rarity 1 day. Three parts: its appendix D. Four parts: its main version (12, 24,
# 44, 10 and 10%) without aperiodicity, which needs a Fourier transform over a day for every alert.
THREE, FOUR = (0.125, 0.35, 0.525, 0), tuple(w / 90 for w in (12, 24, 44, 10))


# ---------------------------------------------------------------- data
def raw(scenario):
    """Wazuh and Suricata alerts of a scenario, with labels, as in the paper: without AMiner, whose alerts have no level, and without the second copy of
    each Suricata alert that Wazuh makes from the file fast.log."""
    path = CACHE / f"{scenario}.pkl"
    if not path.exists():
        with zipfile.ZipFile(fit.RAW / "ait_ads.zip") as z:
            rows = fit.read(z, scenario)
        fit.label(rows, scenario, fit.windows()[scenario])
        CACHE.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pickle.dumps(rows := [r for r in rows if r["tool"] != "aminer" and not str(r["file"]).endswith("fast.log")]))
        return rows
    return pickle.loads(path.read_bytes())  # our own cache file  # nosec B301


def prepared(scenario):
    """Repeats joined. Stored, because the raw alerts of a large scenario need a lot of memory and every job would load them."""
    path = CACHE / f"{scenario}_joined.pkl"
    if not path.exists():
        path.write_bytes(pickle.dumps(fit.without_repeats(raw(scenario))))
    return pickle.loads(path.read_bytes())  # our own cache file  # nosec B301


def prepare(scenario):
    prepared(scenario)


# ---------------------------------------------------------------- the published method
def level_score(r):
    """Risk of the rule level, 0 to 1. Suricata: priority 1 is the most serious."""
    if r["tool"] == "suricata":
        return {1: 0.75, 2: 0.5}.get(r["priority"], 0.25)
    return r["level"] / 15


def _window(t, length, ahead, start, end):
    """Half-length to each side, and the share of the window that lies inside the recording."""
    left, right = (length / 2, length / 2) if ahead else (length, 0)
    inside_left, inside_right = min(left, t - start), min(right, end - t)
    return left, right, inside_left, inside_right


def _nearness(left, right, inside_left, inside_right):
    """Expected weight of an alert in the window, as the paper's code has it: 0.5 for a full window."""
    a, b = inside_left / left, inside_right / right if right else 0.0
    if not a + b:
        return 0.0
    return ((1 - 0.5 * a) * a + (1 - 0.5 * b) * b) / (a + b)


def _near_and_expected(times, all_n, groups, length, ahead, start, end):
    """For each alert of one group: the alerts around it, each weighted by nearness (triangle window), and how many are expected by chance."""
    sums = [0.0, *accumulate(t - start for t in times)]
    for me, t in enumerate(times, 1):
        left, right, il, ir = _window(t, length, ahead, start, end)
        lo, hi = bisect_left(times, t - left), bisect_right(times, t + right) if ahead else me
        near = (me - lo) - ((me - lo) * (t - start) - (sums[me] - sums[lo])) / left
        if right:
            near += (hi - me) - ((sums[hi] - sums[me]) - (hi - me) * (t - start)) / right
        yield near, _nearness(left, right, il, ir) * (il + ir) / (end - start) * (all_n - 1) / groups


def accumulation(*group):
    return [1 - 0.5 ** (near / (1 + expected)) for near, expected in _near_and_expected(*group)]


def rarity(*group):
    return [min(1.0, expected / (near + expected - 1)) if expected else 1.0 for near, expected in _near_and_expected(*group)]


def variety(times, rules, per_group, length, ahead, start, end):
    """Different rules on one entity, each counted by its nearest alert, against the number expected by chance."""
    by_rule, out = defaultdict(list), []
    for t, rule in zip(times, rules):
        by_rule[rule].append(t)
    cache = {}
    for t, rule in zip(times, rules):
        left, right, il, ir = _window(t, length, ahead, start, end)
        found = 0.0
        for ts in by_rule.values():
            i = bisect_right(ts, t)
            near = []
            if i and t - ts[i - 1] <= left:
                near.append((t - ts[i - 1]) / left)
            if right and i < len(ts) and ts[i] - t <= right:
                near.append((ts[i] - t) / right)
            if near:
                found += 1 - min(near)
        w = round((il + ir) / (end - start), 9)
        if w not in cache:
            chance = {r: 1 - exp(-w * n) for r, n in per_group.items()}
            total = sum(chance.values())
            distance = sum((1 - exp(-n * w) * (1 + n * w)) / n for n in per_group.values()) / total / w if w and total else 0.0
            cache[w] = chance, total, distance
        chance, total, distance = cache[w]
        out.append(1 - 0.5 ** (found / (1 + (total - chance[rule]) * (1 - distance))))
    return out


def modules(rows, ahead):
    """[(level, accumulation, variety, rarity)] for the alerts of each tool on its own. Entity: machine for Wazuh, source address for Suricata. 0.5: no entity."""
    out = [None] * len(rows)
    for tool, key in (("wazuh", "host"), ("suricata", "ip")):
        chosen = [i for i, r in enumerate(rows) if r["tool"] == tool]
        if not chosen:
            continue
        start, end = rows[chosen[0]]["time"], rows[chosen[-1]]["time"]
        groups, scores = defaultdict(list), {}
        for i in chosen:
            if rows[i][key]:
                groups[rows[i][key]].append(i)
        per_group = {rule: n / len(groups) for rule, n in Counter(rows[i]["rule"] for i in chosen).items()}
        for members in groups.values():
            times = [rows[i]["time"] for i in members]
            a = accumulation(times, len(chosen), len(groups), MINUTE, ahead, start, end)
            v = variety(times, [rows[i]["rule"] for i in members], per_group, HOUR, ahead, start, end)
            scores.update(zip(members, zip(a, v)))
        rules, rare = defaultdict(list), {}
        for i in chosen:
            rules[rows[i]["rule"]].append(i)
        for members in rules.values():
            rare.update(zip(members, rarity([rows[i]["time"] for i in members], len(chosen), len(rules), DAY, ahead, start, end)))
        for i in chosen:
            out[i] = (level_score(rows[i]), *scores.get(i, (0.5, 0.5)), rare[i])
    return out


def published(rows, ahead, weights=FOUR):
    return [sum(w * s for w, s in zip(weights, m)) for m in modules(rows, ahead)]


# ---------------------------------------------------------------- measures
def auroc(scores, truth, weights=None):
    """Chance that an attack alert has a higher score than an ordinary one; a tie counts half."""
    weights = weights or [1.0] * len(scores)
    order = sorted(zip(scores, truth, weights))
    below = wins = attack = 0.0
    i = 0
    while i < len(order):
        j, yes, no = i, 0.0, 0.0
        while j < len(order) and order[j][0] == order[i][0]:
            yes, no = yes + order[j][2] * order[j][1], no + order[j][2] * (not order[j][1])
            j += 1
        wins += yes * (below + no / 2)
        below, attack, i = below + no, attack + yes, j
    return wins / attack / below


def top(scores, truth, weights, share):
    """Part of the attack that is among the `share` of alerts with the highest scores. Ties: the average over all orders."""
    room, found, total = share * len(scores), 0.0, sum(w for w, t in zip(weights, truth) if t)
    by_score = defaultdict(lambda: [0, 0.0])
    for s, t, w in zip(scores, truth, weights):
        by_score[s][0] += 1
        by_score[s][1] += w * t
    for s in sorted(by_score, reverse=True):
        n, attack = by_score[s]
        found += attack * min(1, room / n)
        room -= n
        if room <= 0:
            break
    return found / total


def measure(rows, scores):
    """Every attack step counts the same. Alerts that may belong to the attack are not scored."""
    known = [(s, bool(r["step"]), r["step"]) for r, s in zip(rows, scores) if not r["unknown"]]
    size = Counter(step for _, t, step in known if t)
    s, truth, weights = [k[0] for k in known], [k[1] for k in known], [1 / size[k[2]] if k[1] else 1.0 for k in known]
    return {"auroc": auroc(s, truth, weights), "auroc_alerts": auroc(s, truth), "top10": top(s, truth, weights, 0.1), "top1": top(s, truth, weights, 0.01),
            "alerts": len(s), "attack": sum(truth), "steps": len(size)}


def reproduce():
    paper = {"wazuh": (0.99, 1.00, 1.00, 0.07, 1.00), "suricata": (0.81, 0.66, 0.96, 0.99, 0.95)}
    rows = raw("russellmitchell")
    print("| Tool | Alerts | Attack | Part | Paper | Ours |\n|---|---:|---:|---|---:|---:|")
    for tool, numbers in paper.items():
        mine = [r for r in rows if r["tool"] == tool]
        truth, m = [bool(r["step"]) for r in mine], modules(mine, True)
        ours = [auroc([x[k] for x in m], truth) for k in range(4)] + [auroc(published(mine, True, THREE), truth)]
        for name, p, o in zip(("rule level", "accumulation 1 min", "variety 1 h", "rarity 1 day", "three parts together"), numbers, ours):
            print(f"| {tool} | {len(mine):,} | {sum(truth):,} | {name} | {p:.2f} | {o:.2f} |")
    for tool, p in (("wazuh", 0.99), ("suricata", 0.97)):
        mine = [r for r in rows if r["tool"] == tool]
        print(f"| {tool} | | | past only: four of the five parts | {p:.2f} (all five) | {auroc(published(mine, False), [bool(r['step']) for r in mine]):.2f} |")


# ---------------------------------------------------------------- our score
def severity(r):
    """Wazuh: the four classes of its own console (0 to 6, 7 to 11, 12 to 14, 15). Suricata: its three priorities."""
    if r["tool"] == "suricata":
        return {1: "high", 2: "medium"}.get(r["priority"], "low")
    return "low" if r["level"] < 7 else "medium" if r["level"] < 12 else "high" if r["level"] < 15 else "critical"


def engine(rows, machines, config=None):
    """The real path of an alert: its own score, grouping, risk of its entities. An alert is worth the highest score among the entities it counts for, right
    after it came in; an alert that counts for none (routine) only its own points."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    import app.models.ips  # noqa: F401
    from app.core.config import settings
    from app.core.database import Base
    from app.detection.attack_tags import ATTACK_TAGS
    from app.models.detection import Detection
    from app.models.risk import RiskContribution
    from app.models.telemetry import SecurityEvent
    from app.risk.engine import assess
    from app.services.risk_service import finish_alert

    settings.CORRELATION_MACHINES = machines
    bind = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind)
    db, out = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)(), []
    for r in rows:
        kind = "login_success" if "authentication_success" in r["groups"] else "login_failed" if "authentication_failed" in r["groups"] else "alert"
        if len(r["tactics"]) == 1:  # several tactics for one rule: unknown which one
            ATTACK_TAGS[r["rule"][:100]] = fit.SimpleNamespace(tactic=r["tactics"][0].lower().replace(" ", "-"), technique=None)
        event = SecurityEvent(timestamp=fit.datetime.fromtimestamp(r["time"], fit.timezone.utc), source=r["tool"], event_type=kind, username=r["raw_user"],
                              source_ip=r["raw_ip"] or "unknown", resource=r["host"], severity=severity(r), metadata_json={"host": r["host"]})
        db.add(event)
        db.flush()
        d = Detection(event_id=event.id, rule_name=r["rule"][:100], description=r["rule"], severity=severity(r), confidence_score=0.5)
        db.add(d)
        db.commit()
        finish_alert(d, db)
        db.refresh(d)
        assess(event, [d], db, config)
        out.append(max([d.risk_score.composite_score, *(c.score_after for c in db.query(RiskContribution).filter(RiskContribution.event_id == event.id))]))
        db.expunge_all()
        if len(out) % fit.CLEAN_UP == 0:
            gc.collect()
    db.close()
    return out


def fast(rows, half_life=336, routine=5, repeats=False):
    """What the engine does for machines, without a database and without the points for the incident. To compare settings; a test compares it with the engine."""
    from app.risk.config import RiskConfig
    from app.risk.model import State, add, breakdown
    from app.services.risk_service import SEVERITY_WEIGHTS
    config, state, out = RiskConfig(half_life_hours=half_life), defaultdict(State), []
    flags = routine_flags(rows, routine) if routine else [False] * len(rows)
    for r, is_routine in zip(rows, flags):
        points = SEVERITY_WEIGHTS[severity(r)] + 12.5 + 5 + 5  # confidence 0.5, no sensitive address, unknown person
        tactic = r["tactics"][0] if len(r["tactics"]) == 1 else None
        if not is_routine:
            add(state[r["host"]], fit.datetime.fromtimestamp(r["time"], fit.timezone.utc), r["rule"], tactic, points, True, 0, config, repeats)
        out.append(points if is_routine else breakdown(state[r["host"]], config)["score"])
    return out


# ---------------------------------------------------------------- comparison
def count_1h(rows):
    seen, out = defaultdict(list), []
    for r in rows:
        times = seen[r["host"]]
        times.append(r["time"])
        out.append(len(times) - bisect_left(times, r["time"] - HOUR))
    return out


NEW, OLD, RIVAL = "ours with machines", "ours as it was", "published, past only"
LEVEL, AHEAD, RARE, ROUTINE = "rule level only", "published, looks 12 h ahead", "rarity only, past only", "routine alerts last, then rule level"
METHODS = {LEVEL: lambda rows: [level_score(r) for r in rows], "alerts on the machine in 1 h": count_1h, RIVAL: lambda rows: published(rows, False),
           AHEAD: lambda rows: published(rows, True), "published without rarity, past only": lambda rows: published(rows, False, THREE),
           RARE: lambda rows: [m[3] for m in modules(rows, False)],
           ROUTINE: lambda rows: [level_score(r) - 2 * f for r, f in zip(rows, routine_flags(rows, 5))],
           OLD: lambda rows: engine(rows, False), NEW: lambda rows: engine(rows, True)}


def one(job):
    scenario, method = job
    rows, start = prepared(scenario), time.perf_counter()
    gc.disable()  # engine() cleans up itself
    return scenario, method, measure(rows, METHODS[method](rows)), round(time.perf_counter() - start)


def compare(scenarios, workers, out=None):
    """out: file for finished results, so that an interrupted run continues and nothing is computed twice."""
    found = json.loads(out.read_text(encoding="utf-8")) if out and out.exists() else {}
    for s in scenarios:  # one after the other, each in a process that gives its memory back: a large scenario needs some GB
        with ProcessPoolExecutor(1, mp_context=mp.get_context("spawn")) as pool:
            pool.submit(prepare, s).result()
    jobs = [(s, m) for m in (NEW, OLD, *METHODS) for s in scenarios if f"{s} | {m}" not in found]
    with ProcessPoolExecutor(workers, mp_context=mp.get_context("spawn")) as pool:
        for job in as_completed([pool.submit(one, j) for j in dict.fromkeys(jobs)]):
            s, m, result, seconds = job.result()
            found[f"{s} | {m}"] = {**result, "seconds": seconds}
            print(f"{s:16} {m:38} {result['auroc']:.3f}  {seconds} s", flush=True)
            if out:
                out.write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
    return found


def report(found, scenarios):
    from eval.significance import sign_flip
    from lab.correlation_eval import difference
    value = lambda s, m, k="auroc": 100 * found[f"{s} | {m}"][k]
    main = [value(s, NEW) - value(s, RIVAL) for s in scenarios]
    out = ["## Main test", "", f"{NEW} minus {RIVAL}: **{difference(main)} points of AUROC**, exact paired sign-flip test p = {sign_flip(main):.3f} "
           f"({len(main)} pairs, so the smallest possible p is {2 / 2 ** len(main):.3f}). Per attack: " + ", ".join(f"{s} {d:+.1f}" for s, d in zip(scenarios, main)) + ".",
           "", "## All methods", "", "Means over the attacks. AUROC: chance that an attack alert stands above an ordinary one; 50% is guessing.", "",
           f"| Method | AUROC | Attack in the top 10% | Attack in the top 1% | AUROC, every alert the same | {NEW} minus this, AUROC |", "|---|---:|---:|---:|---:|---|"]
    for m in METHODS:
        mean = lambda k: sum(value(s, m, k) for s in scenarios) / len(scenarios)
        out.append(f"| {m} | {mean('auroc'):.1f}% | {mean('top10'):.0f}% | {mean('top1'):.0f}% | {mean('auroc_alerts'):.1f}% | "
                   + ("" if m == NEW else difference([value(s, NEW) - value(s, m) for s in scenarios])) + " |")
    out += ["", "AUROC for each attack:", "", "| Method | " + " | ".join(scenarios) + " |", "|---|" + "---:|" * len(scenarios)]
    out += [f"| {m} | " + " | ".join(f"{value(s, m):.1f}%" for s in scenarios) + " |" for m in METHODS]
    sizes = [found[f"{s} | {NEW}"] for s in scenarios]
    out += ["| *scored alerts* | " + " | ".join(f"{x['alerts']:,}" for x in sizes) + " |", "| *attack alerts, steps* | " + " | ".join(f"{x['attack']}, {x['steps']}" for x in sizes) + " |"]
    return "\n".join(out)


def setting(job):
    half_life, routine, repeats = job
    return job, [measure(rows, fast(rows, half_life, routine, repeats)) for rows in map(prepared, DEVELOP)]


def settings_table(workers):
    jobs = [(h, k, r) for h in (0.5, 2, 24, 336) for k in (0, 3, 5, 10, 20) for r in (True, False)]
    print("| Half-life (h) | Routine from | Repeats add up | " + " | ".join(f"{s}: AUROC, top 1%" for s in DEVELOP) + " | mean AUROC |\n|---|---|---|---:|---:|---:|")
    with ProcessPoolExecutor(workers, mp_context=mp.get_context("spawn")) as pool:
        table = sorted(pool.map(setting, jobs), key=lambda x: -sum(m["auroc"] for m in x[1]))
    for (h, k, r), ms in table:
        print(f"| {h} | {k or 'never'} | {'yes' if r else 'no'} | " + " | ".join(f"{m['auroc']:.1%}, {m['top1']:.0%}" for m in ms) + f" | {sum(m['auroc'] for m in ms) / 2:.1%} |")


def final(workers):
    from lab.labels import git_sha
    target = RESULTS / "ait_ads_risk_final.json"
    if target.exists():
        raise SystemExit("The final run was done already. It is not repeated.")
    found = compare(UNSEEN, workers, CACHE / "final.json")
    target.write_text(json.dumps({"git_sha": git_sha(), "scenarios": UNSEEN, "results": found}, indent=1) + "\n", encoding="utf-8")
    text = report(found, UNSEEN)
    (RESULTS / "ait_ads_risk_final.md").write_text(HEAD + text + "\n", encoding="utf-8")
    print(text)


HEAD = """# Which alerts first? Accumulated risk on recorded attacks by other people: AIT-ADS, six scenarios

- Data: Landauer et al. 2024, arXiv 2308.12627, CC BY 4.0. Published method: Uetz et al. 2026, arXiv 2609.02465. Plan, frozen before this run: `improvement/AIT_ADS_RISK.md`. One run, nothing was tuned afterwards.
- Alerts of Wazuh and Suricata, the same alert again within 60 s joined, each attack step counting the same. Intervals: 95% t interval over the attacks.
- The six attacks follow one plan, so they are not six independent proofs. A company network, not a bank. Not event-level lab data: these alerts come from real tools in a simulated network.

"""


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["reproduce", "settings", "develop", "final"])
    ap.add_argument("--final", action="store_true", help="needed for the six other scenarios")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    if a.mode == "reproduce":
        reproduce()
    elif a.mode == "settings":
        settings_table(a.workers)
    elif a.mode == "develop":
        print(report(compare(DEVELOP, a.workers), DEVELOP))
    elif not a.final:
        raise SystemExit("Pass --final only for the one final run.")
    else:
        final(a.workers)
