"""Does risk that builds up per entity find slow attacks that single alerts miss? (P5.4 to P5.6, RQ2)

  backend\\.venv-win\\Scripts\\python -m lab.risk_eval tune      seeds 1 to 5: choose the settings, sensitivity
  backend\\.venv-win\\Scripts\\python -m lab.risk_eval final     seeds 11 to 20: chosen settings, simpler methods, ablation

Development campaigns only. Each stream is replayed once through the real engine and the evidence it stored is kept in
lab/out/risk. Every method is then computed from the same evidence with the engine's own arithmetic (app/risk/model.py).
"""
import argparse
import contextlib
import hashlib
import io
import json
import multiprocessing as mp
import pickle
import random
import sys
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from statistics import mean

from lab import holdout, runner
from lab.clock import PROFILES
from lab.correlation_eval import attack_key, difference, share_addresses
from lab.generate import build_stream
from lab.labels import git_sha
from lab.multiseed import t_interval

sys.path.insert(0, str(runner.ROOT / "backend"))
from app.risk.config import ACTIVE  # noqa: E402
from app.risk.model import State, add, breakdown, level  # noqa: E402

RESULTS = Path(__file__).resolve().parent / "results"
CACHE = Path(__file__).resolve().parent / "out" / "risk"


def code_version():
    """Changes with every edit to the rules, the engine, the generator or the campaigns, so old replays are never reused."""
    root = Path(__file__).resolve().parents[1]
    files = sorted([*(root / "backend/app").rglob("*.py"), *(root / "backend/app").rglob("*.json"), *(root / "lab").glob("*.py"), *(root / "lab/scenarios").glob("*")])
    digest = hashlib.sha256()
    for f in files:
        digest.update(f.relative_to(root).as_posix().encode() + b"\0" + f.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:12]


SPEEDS = sorted(PROFILES, key=PROFILES.get)
STREAMS = ("normal load", "shared addresses", "roaming customers", "C7")
TUNE_SEEDS, FINAL_SEEDS = range(1, 6), range(11, 21)
HALF_LIVES, TICKETS = (24, 72, 168, 336), range(30, 121, 10)
WINDOWS, COUNTS = (24, 72, 168, 336, 720), range(2, 13)
QUARANTINES = (140, 160, 200, 250, 300)
MAX_FALSE_TICKETS = 1.0   # per run (60 customers and one analyst), on average over all tuning runs. Set before the first run
FACTORS = ("severity", "confidence", "asset", "actor")
BENIGN = "benign"


def roam(events, labels, seed):
    """3 in 10 customers also use a mobile network: 3 in 10 of their events come from one of 10 carrier addresses.
    Without this, no customer in the lab ever changes address, and "login from a new address" would be a perfect signal."""
    rng = random.Random(seed)
    roamers = {f"cust{i:03d}" for i in range(1, 61) if rng.random() < 0.3}
    return [{**e, "source_ip": f"192.0.2.{rng.randrange(210, 220)}"}
            if not labels[e["lab_id"]]["attack"] and e["username"] in roamers and rng.random() < 0.3 else e for e in events]


# ---------------------------------------------------------------- one replay
def replay(job):
    """Runs one stream through the engine and returns everything the methods below need."""
    stream, speed, seed = job
    path = CACHE / code_version() / f"{stream.replace(' ', '_')}-{speed}-{seed}.pkl"
    if path.exists():
        return pickle.loads(path.read_bytes())  # our own cache file  # nosec B301
    events, labels = build_stream(["C7"] if stream == "C7" else holdout.development_ids(), speed, seed)
    if stream == "shared addresses":
        events = share_addresses(events)
    elif stream == "roaming customers":
        events = roam(events, labels, seed)
    out = evidence(job, events, labels)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pickle.dumps(out))
    return out


def evidence(job, events, labels):
    """Runs any labelled stream through the engine."""
    with contextlib.redirect_stdout(io.StringIO()):
        db, dets = runner.open_replay(events)
    from app.models.detection import RiskScore
    from app.models.risk import RiskContribution
    from app.correlation.entities import UNPROVEN_USER_EVENTS
    from app.services.incident_service import ACCUMULATED_RISK
    label_of = lambda lab: attack_key(lab) if lab["attack"] else BENIGN
    start, alerted, false_alerts = {}, {}, 0
    for e in events:
        if labels[e["lab_id"]]["attack"]:
            start.setdefault(label_of(labels[e["lab_id"]]), e["timestamp"])
    time_of = {e["lab_id"]: e["timestamp"] for e in events}
    for d in dets:
        if d["rule_name"] == ACCUMULATED_RISK:
            continue
        who = label_of(labels[d["lab_id"]])
        if who == BENIGN:
            false_alerts += 1
        else:
            alerted.setdefault(who, time_of[d["lab_id"]])
    parts = {r.detection_id: (r.base_severity_weight, r.confidence_factor, r.asset_criticality, r.actor_privilege) for r in db.query(RiskScore)}
    # Events were inserted in order into an empty database, so event ids are positions.
    items = [(events[c.event_id - 1]["timestamp"], c.event_id, label_of(labels[events[c.event_id - 1]["lab_id"]]), (c.kind, c.value), c.rule_name,
              c.tactic, c.points, parts.get(c.detection_id), c.chain_tactics) for c in db.query(RiskContribution).order_by(RiskContribution.id)]
    engine_tickets = sum(d["rule_name"] == ACCUMULATED_RISK for d in dets)
    from app.models.ips import BlockedIP
    engine_blocked = {b.ip_address for b in db.query(BlockedIP)}
    db.close()
    users = defaultdict(list)
    for e in events:
        if e["event_type"] not in UNPROVEN_USER_EVENTS and e["username"]:
            users[e["source_ip"]].append((e["timestamp"], e["username"].lower()))
    out = {"job": job, "attacks": start, "alerted": alerted, "false_alerts": false_alerts, "items": items, "engine_tickets": engine_tickets, "engine_blocked": engine_blocked, "users": dict(users),
           "benign_ips": {e["source_ip"] for e in events if not labels[e["lab_id"]]["attack"]}}
    return out


# ---------------------------------------------------------------- the methods
class Risk:
    """The engine's score. `without` removes one part; `points` scales the points of weak signals or alert factors."""

    def __init__(self, config=ACTIVE, without=None, scale=None):
        self.c = {"fading": replace(config, half_life_hours=1e9), "tactic diversity": replace(config, diversity=0.0),
                  "chain context": replace(config, chain=0.0)}.get(without, config)
        self.without, self.scale = without, scale or {}
        self.states, self.shares = {}, {}

    def feed(self, item):
        moment, _, who, entity, rule, tactic, points, parts, chain = item
        if parts is None:
            if self.without == "weak signals":
                return None
            points *= self.scale.get("weak", 1)
        else:
            points = sum(p * self.scale.get(f, 1) for f, p in zip(FACTORS, parts) if f != self.without)
        s = self.states.setdefault(entity, State())
        before = s.as_of
        old = level_index(breakdown_at(s, moment, self.c), self.c)
        add(s, moment, rule, tactic, points, parts is not None, chain, self.c)
        share = self.shares.setdefault(entity, Counter())
        if before:
            f = 0.5 ** ((s.as_of - before).total_seconds() / 3600 / self.c.half_life_hours)
            for k in share:
                share[k] *= f
        share[who] += points
        score = breakdown(s, self.c)["score"]
        return score, old, level_index(score, self.c), share, s.alert_events


def breakdown_at(state, moment, config):
    from app.risk.model import fade
    if state.as_of is None:
        return 0.0
    copy = State(state.as_of, dict(state.sources), state.chain, state.alert_events)
    fade(copy, moment, config)
    return breakdown(copy, config)["score"]


def level_index(score, config):
    from app.risk.model import LEVELS
    return LEVELS.index(level(score, config))


class Count:
    """The simple alternative: the number of alerts and weak signals of an entity in a sliding window."""

    def __init__(self, window_hours, ticket):
        self.window, self.ticket, self.seen = timedelta(hours=window_hours), ticket, defaultdict(deque)

    def feed(self, item):
        seen = self.seen[item[3]]
        while seen and seen[0][0] < item[0] - self.window:
            seen.popleft()
        old = len(seen) >= self.ticket
        seen.append((item[0], item[2]))
        return len(seen), int(old), int(len(seen) >= self.ticket), Counter(w for _, w in seen), 0


def run(method, data):
    """What a method adds to the alerts. A ticket belongs to whoever supplied most of its points."""
    found, false, opened, peaks, blocked, benign_high = {}, 0, 0, {}, {}, set()
    by_event = defaultdict(list)
    for item in data["items"]:
        by_event[item[1]].append(item)
    for items in by_event.values():
        risen = []
        for item in items:
            result = method.feed(item)
            if result is None:
                continue
            score, old, new, share, alert_events = result
            entity, who = item[3], share.most_common(1)[0][0]
            peaks[entity] = max(peaks.get(entity, 0), score)
            if new and who == BENIGN:
                benign_high.add(entity)
            if new and not old and item[7] is None:
                risen.append((score, who))
            if entity[0] == "ip" and isinstance(method, Risk) and item[7] is not None and alert_events >= method.c.quarantine_alerts and new == 3 and not is_shared(data, entity[1], item[0], method.c):
                blocked.setdefault(entity[1], item[0])
        if risen:  # one ticket per event, as in the engine
            opened += 1
            who = max(risen, key=lambda r: r[0])[1]
            if who == BENIGN:
                false += 1
            else:
                found.setdefault(who, items[0][0])
    return {"found": found, "false": false, "peaks": peaks, "blocked": blocked, "benign_high": benign_high,
            "opened": opened, "wrongful": sum(ip in data["benign_ips"] for ip in blocked)}


def is_shared(data, ip, moment, config):
    """The engine's own check before it blocks: do many people use this address while logged in?"""
    from app.correlation.config import ACTIVE as CORRELATION
    since = moment - timedelta(days=config.shared_ip_days)
    return len({u for t, u in data["users"].get(ip, ()) if since <= t <= moment}) >= CORRELATION.shared_ip_users


def rate(data, result=None):
    return len(set(data["alerted"]) | set(result["found"] if result else ())) / len(data["attacks"])


def cells(datas, value):
    """Mean over all stream and speed combinations, each counting the same."""
    groups = defaultdict(list)
    for d in datas:
        groups[d["job"][:2]].append(value(d))
    return mean(mean(v) for v in groups.values())


# ---------------------------------------------------------------- tuning
def score_setting(args):
    label, make, datas = args
    results = [run(make(), d) for d in datas]
    by_id = {id(d): r for d, r in zip(datas, results)}
    out = {"label": label, "detected": cells(datas, lambda d: rate(d, by_id[id(d)])), "false": cells(datas, lambda d: by_id[id(d)]["false"]),
           "slow": mean(rate(d, r) for d, r in zip(datas, results) if d["job"][1] == "low-and-slow")}
    return out


class Make:
    """A picklable recipe for a method."""

    def __init__(self, kind, *args, **kw):
        self.kind, self.args, self.kw = kind, args, kw

    def __call__(self):
        return self.kind(*self.args, **self.kw)


def best(rows):
    """Selection rule, fixed before the first run: within the false-ticket budget, find the most attacks. Ties: fewer false tickets, then shorter memory."""
    allowed = [r for r in rows if r["false"] <= MAX_FALSE_TICKETS]
    return max(allowed, key=lambda r: (round(r["detected"], 6), -r["false"], -r["label"][1], r["label"][2]))


def spearman(a, b):
    def ranks(xs):
        order, out = sorted(range(len(xs)), key=lambda i: xs[i]), [0.0] * len(xs)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
                j += 1
            for k in range(i, j + 1):
                out[order[k]] = (i + j) / 2
            i = j + 1
        return out
    ra, rb = ranks(a), ranks(b)
    ma, mb = mean(ra), mean(rb)
    top = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    return top / (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** 0.5


def tune(datas, pool):
    jobs = [(("risk", h, t), Make(Risk, replace(ACTIVE, half_life_hours=h, ticket=t, escalate=1e9, quarantine=1e9)), datas) for h in HALF_LIVES for t in TICKETS]
    jobs += [(("count", w, n), Make(Count, w, n), datas) for w in WINDOWS for n in COUNTS]
    rows = list(pool.map(score_setting, jobs))
    risk_rows, count_rows = [r for r in rows if r["label"][0] == "risk"], [r for r in rows if r["label"][0] == "count"]
    chosen = {"risk": best(risk_rows), "count": best(count_rows)}
    alone = cells(datas, rate)
    out = ["# Accumulated risk: choosing the settings (P5.3, P5.5)", "",
           f"Development campaigns, seeds {TUNE_SEEDS[0]} to {TUNE_SEEDS[-1]}, {len(STREAMS)} streams and 3 speeds. **Event-level lab only**; the author wrote the attacks, the rules and the engine.", "",
           f"**Rule, fixed before the first run:** among settings with at most {MAX_FALSE_TICKETS:.0f} false ticket per run on average, take the one that finds the most attacks. "
           "Ties go to fewer false tickets, then to the shorter memory. The simple count is tuned with the same rule.", "",
           f"Alerts alone find {alone:.1%} of the attacks.", "",
           "Each cell: attacks found by alerts or accumulated risk, and false tickets per run. The chosen setting is bold.", "",
           "## Accumulated risk", "", "| Ticket at | " + " | ".join(f"half-life {h} h" for h in HALF_LIVES) + " |", "|---:|" + "---:|" * len(HALF_LIVES)]

    def grid(rows, xs, ys, pick):
        by = {r["label"][1:]: r for r in rows}
        return [f"| {y} | " + " | ".join(("**{}**" if by[x, y] is pick else "{}").format(f"{by[x, y]['detected']:.1%}, {by[x, y]['false']:.1f}") for x in xs) + " |" for y in ys]
    out += grid(risk_rows, HALF_LIVES, TICKETS, chosen["risk"])
    out += ["", "## Simple count of alerts and weak signals", "", "| Ticket at | " + " | ".join(f"window {w} h" for w in WINDOWS) + " |", "|---:|" + "---:|" * len(WINDOWS)]
    out += grid(count_rows, WINDOWS, COUNTS, chosen["count"])

    _, h, t = chosen["risk"]["label"]
    base = replace(ACTIVE, half_life_hours=h, ticket=t, escalate=2 * t)
    out += ["", "## Quarantine limit", "", "Always at least two alerting events. *Wrongful* means that the address is also used by a customer or an employee.", "",
            "| Limit | Blocked per run | " + " | ".join(f"Wrongful per run, {s}" for s in STREAMS) + " | Single-address attackers with 2 or more alerts that are blocked |", "|---:|---:|" + "---:|" * (len(STREAMS) + 1)]
    quarantine = {}
    for q in QUARANTINES:
        results = [(d, run(Risk(replace(base, quarantine=q)), d)) for d in datas]
        wrong = {s: mean(r["wrongful"] for d, r in results if d["job"][0] == s) for s in STREAMS}
        eligible = blocked = 0
        for d, r in results:
            events = defaultdict(set)
            for i in d["items"]:
                if i[3][0] == "ip" and i[7] is not None and i[3][1] not in d["benign_ips"]:
                    events[i[3][1]].add(i[1])
            many = {ip for ip, e in events.items() if len(e) >= 2}
            eligible, blocked = eligible + len(many), blocked + len(many & set(r["blocked"]))
        quarantine[q] = {"wrong": wrong, "blocked": blocked / eligible}
        out.append(f"| {q} | {mean(len(r['blocked']) for _, r in results):.2f} | " + " | ".join(f"{wrong[s]:.2f}" for s in STREAMS) + f" | {blocked}/{eligible} ({blocked / eligible:.0%}) |")

    out += ["", "## Sensitivity (P5.5)", "", "One weight changed by half at a time, with the chosen settings. *Rank agreement* is the Spearman correlation of the highest scores with the default "
            "(1 means the same order), among entities that reach the ticket limit by default. The others are ordinary customers whose order hardly changes and would hide any difference.", "", "| Change | Rank agreement | Attacks found | False tickets per run | Wrongful quarantines per run |", "|---|---:|---:|---:|---:|"]
    q0 = min((q for q in QUARANTINES if q >= 2 * t and quarantine[q]["wrong"]["normal load"] == quarantine[q]["wrong"]["roaming customers"] == quarantine[q]["wrong"]["C7"] == 0), default=max(QUARANTINES))
    base = replace(base, quarantine=q0)
    reference = [run(Risk(base), d) for d in datas]
    variants = [("none", base, {})]
    for name in ("weak",) + FACTORS:
        variants += [(f"{'weak-signal points' if name == 'weak' else name + ' factor'} {sign}50%", base, {name: f}) for sign, f in (("-", 0.5), ("+", 1.5))]
    for name in ("diversity", "chain", "half_life_hours", "ticket", "quarantine"):
        variants += [(f"{name.replace('_hours', '').replace('_', '-')} {sign}50%", replace(base, **{name: getattr(base, name) * f}), {}) for sign, f in (("-", 0.5), ("+", 1.5))]
    for label, config, scale in variants:
        rs = [run(Risk(config, scale=scale), d) for d in datas]
        high = [[e for e, v in a["peaks"].items() if v >= base.ticket] for a in reference]
        agree = [spearman([a["peaks"][e] for e in top], [b["peaks"][e] for e in top]) for a, b, top in zip(reference, rs, high) if len(top) > 2]
        by = {id(d): r for d, r in zip(datas, rs)}
        out.append(f"| {label} | {mean(agree):.3f} | {cells(datas, lambda d: rate(d, by[id(d)])):.1%} | {cells(datas, lambda d: by[id(d)]['false']):.2f} | {cells(datas, lambda d: by[id(d)]['wrongful']):.2f} |")
    settings = {"half_life_hours": h, "ticket": t, "escalate": 2 * t, "quarantine": q0, "count_window_hours": chosen["count"]["label"][1], "count": chosen["count"]["label"][2]}
    out += ["", f"Chosen: `{settings}`. The quarantine limit is the lowest one, not below the escalation limit, without a wrongful block in every stream except *shared addresses*."]
    return out, {"chosen": settings, "rows": rows}


# ---------------------------------------------------------------- final comparison
def final(datas, _pool):
    chosen = json.loads((RESULTS / "risk_tuning.json").read_text(encoding="utf-8"))["chosen"]
    for key in ("half_life_hours", "ticket", "escalate", "quarantine"):
        if getattr(ACTIVE, key) != chosen[key]:
            raise SystemExit(f"app/risk/config.py does not hold the chosen settings: {key} is {getattr(ACTIVE, key)}, chosen {chosen[key]}")
    full, simple = "accumulated risk", f"simple count ({chosen['count']} in {chosen['count_window_hours']} h)"
    parts = ("weak signals", "fading", "tactic diversity", "chain context") + FACTORS
    methods = {full: Make(Risk), simple: Make(Count, chosen["count_window_hours"], chosen["count"]), **{f"without {p}": Make(Risk, without=p) for p in parts}}
    res = {n: [run(m(), d) for d in datas] for n, m in methods.items()}
    different = [d["job"] for d, r in zip(datas, res[full]) if r["opened"] != d["engine_tickets"] or set(r["blocked"]) != d["engine_blocked"]]
    if different:
        raise SystemExit(f"The evaluation does not match the engine in {different}. Delete lab/out/risk if the engine changed.")
    select = lambda s, sp: [i for i, d in enumerate(datas) if d["job"][:2] == (s, sp)]

    def interval(xs):
        t = t_interval(xs)
        return f"{100 * t['mean']:.1f}%" + (f" ({100 * t['ci95'][0]:.1f} to {100 * t['ci95'][1]:.1f})" if t["ci95"] else "")
    out = ["# Accumulated risk against alerts alone (P5.4, P5.6, RQ2)", "",
           f"Development campaigns, seeds {FINAL_SEEDS[0]} to {FINAL_SEEDS[-1]}, which were not used to choose the settings. Mean over seeds with a 95% t interval.", "",
           "- **Event-level lab only.** The author wrote the campaigns, the rules, the weak signals and the engine. The campaigns are the ones the settings were chosen on; only the seeds are new.",
           "- C2 and C4 are held out and were not run (P8.6).",
           "- *Alerts alone* is the system before P5. Every alert in the lab already scores 60 or more, so it opens a ticket by itself. The other methods come on top of the alerts.",
           "- An attack counts as found when an alert fires on one of its events, or when a ticket opens to which the attack supplied most of the points. A ticket from mostly benign points is false.",
           "- *Shared addresses*: customers, staff and most attackers sit behind 3 addresses. *Roaming customers*: 3 in 10 customers sometimes use one of 10 mobile addresses.", "",
           "## Attacks found", "", f"| Stream | Speed | Alerts alone | + {simple} | + accumulated risk | Accumulated risk minus alerts, points | Accumulated risk minus count, points |", "|---|---|---|---|---|---|---|"]
    for s in STREAMS:
        for sp in SPEEDS:
            ids = select(s, sp)
            a, c, r = [rate(datas[i]) for i in ids], [rate(datas[i], res[simple][i]) for i in ids], [rate(datas[i], res[full][i]) for i in ids]
            out.append(f"| {s} | {sp} | {interval(a)} | {interval(c)} | {interval(r)} | {difference([100 * (x - y) for x, y in zip(r, a)])} | {difference([100 * (x - y) for x, y in zip(r, c)])} |")
    out += ["", "## Which attacks, normal load and C7", "", "Runs in which the attack was found, of 10. *Only by*: missed by the alerts. Delay: hours of simulated time from the start of the attack to the ticket.", "",
            "| Campaign | Speed | Alerts alone | Only by the count | Only by accumulated risk | Mean delay, accumulated risk |", "|---|---|---:|---:|---:|---:|"]
    for s in ("normal load", "C7"):
        for who in sorted({w for i in select(s, "fast") for w in datas[i]["attacks"]}):
            for sp in SPEEDS:
                ids = select(s, sp)
                extra = [i for i in ids if who in res[full][i]["found"] and who not in datas[i]["alerted"]]
                n_count = sum(who in res[simple][i]["found"] and who not in datas[i]["alerted"] for i in ids)
                delay = [(res[full][i]["found"][who] - datas[i]["attacks"][who]).total_seconds() / 3600 for i in extra]
                out.append(f"| {who[0]} | {sp} | {sum(who in datas[i]['alerted'] for i in ids)} | {n_count} | {len(extra)} | {f'{mean(delay):.1f} h' if delay else ''} |")
    out += ["", "## What it costs", "", "Per run. *False tickets* come on top of the false alerts. *Benign entities over the limit* also counts those that false alerts pushed there. "
            "*Wrongful*: a blocked address that a customer or employee also uses.", "",
            "| Stream | Speed | False alerts | Tickets opened by accumulated risk | False tickets, count | False tickets, accumulated risk | Benign entities over the limit | Quarantines | Wrongful |", "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for s in STREAMS:
        for sp in SPEEDS:
            ids = select(s, sp)
            m = lambda f: mean(f(i) for i in ids)
            out.append(f"| {s} | {sp} | {m(lambda i: datas[i]['false_alerts']):.1f} | {m(lambda i: res[full][i]['opened']):.1f} | {m(lambda i: res[simple][i]['false']):.1f} | {m(lambda i: res[full][i]['false']):.1f} | "
                       f"{m(lambda i: len(res[full][i]['benign_high'])):.1f} | {m(lambda i: len(res[full][i]['blocked'])):.1f} | {m(lambda i: res[full][i]['wrongful']):.1f} |")

    def lost(rs):
        per_seed = defaultdict(list)
        for i, d in enumerate(datas):
            per_seed[d["job"][2]].append(100 * (rate(d, res[full][i]) - rate(d, rs[i] if rs else None)))
        return difference([mean(v) for v in per_seed.values()])
    out += ["", "## Ablation: one part removed, same limits", "", "Mean over all streams and speeds. *Lost*: attacks found by the full score minus this method, in points, "
            "paired by seed with a 95% t interval.", "",
            "| Method | Attacks found | Lost against the full score | Low-and-slow only | False tickets per run | Quarantines per run | Wrongful per run |", "|---|---:|---|---:|---:|---:|---:|",
            f"| alerts alone | {cells(datas, rate):.1%} | {lost(None)} | {cells([d for d in datas if d['job'][1] == 'low-and-slow'], rate):.1%} | 0.00 | | |"]
    for n, rs in res.items():
        by = {id(d): r for d, r in zip(datas, rs)}
        slow = [d for d in datas if d["job"][1] == "low-and-slow"]
        q = [f"{cells(datas, lambda d: len(by[id(d)]['blocked'])):.2f}", f"{cells(datas, lambda d: by[id(d)]['wrongful']):.2f}"] if n != simple else ["", ""]
        out.append(f"| {n} | {cells(datas, lambda d: rate(d, by[id(d)])):.1%} | {'' if n == full else lost(rs)} | {cells(slow, lambda d: rate(d, by[id(d)])):.1%} | {cells(datas, lambda d: by[id(d)]['false']):.2f} | {q[0]} | {q[1]} |")
    summary = [{"job": d["job"], "alerts_alone": rate(d), **{n: {"found": rate(d, res[n][i]), "false": res[n][i]["false"], "blocked": len(res[n][i]["blocked"]),
                                                                  "wrongful": res[n][i]["wrongful"]} for n in res}} for i, d in enumerate(datas)]
    return out, {"chosen": chosen, "runs": summary}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["tune", "final"])
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    seeds = TUNE_SEEDS if a.mode == "tune" else FINAL_SEEDS
    jobs = [(s, sp, seed) for s in STREAMS for sp in SPEEDS for seed in seeds]
    with ProcessPoolExecutor(a.workers, mp_context=mp.get_context("spawn")) as pool:
        lines, data = (tune if a.mode == "tune" else final)(list(pool.map(replay, jobs)), pool)
    name = "risk_tuning" if a.mode == "tune" else "risk"
    (RESULTS / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (RESULTS / f"{name}.json").write_text(json.dumps({"git_sha": git_sha(), "seeds": list(seeds), **data}) + "\n", encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
