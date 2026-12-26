"""How well does the correlation engine group alerts? (P4.6 to P4.8)

  backend\\.venv-win\\Scripts\\python -m lab.correlation_eval tune       seeds 1 to 5:  compare window and merge settings
  backend\\.venv-win\\Scripts\\python -m lab.correlation_eval final      seeds 11 to 20: the chosen settings against simpler methods

Development campaigns only. Metrics are explained in improvement/CORRELATION_DESIGN.md. Each stream is replayed once
through the real engine; its alerts are then grouped again with every setting.
"""
import argparse
import contextlib
import gc
import io
import json
import multiprocessing as mp
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from statistics import mean, stdev

from lab import holdout, runner
from lab.clock import PROFILES
from lab.generate import build_stream
from lab.labels import git_sha
from lab.multiseed import T95, t_interval

RESULTS = Path(__file__).resolve().parent / "results"
SPEEDS = sorted(PROFILES, key=PROFILES.get)
# name -> (campaigns, copies of each)
STREAMS = {"normal load": (holdout.development_ids(), 1), "shared addresses": (holdout.development_ids(), 1),
           "crowded": (holdout.development_ids(), 2), "C7": (["C7"], 1)}
NAT_ADDRESSES = 3
ONE_PER_ALERT = "one incident per alert (before P4)"
FULL = "full engine"
METHODS = {
    ONE_PER_ALERT: None,
    "same source IP": {"kinds": ("event", "ip"), "use_strength": False, "use_tactic_order": False},
    "all entities, no weak or strong evidence": {"use_strength": False},
    "without tactic order": {"use_tactic_order": False},
    FULL: {},
}
WINDOWS, MERGES = (6, 24, 48, 72, 120, 168), (1, 2, 3, 5)


def regroup(db, options):
    """Group all stored detections again. Returns ({detection id: incident id}, {detection id: tactics in its incident then})."""
    from dataclasses import replace

    from app.correlation.config import ACTIVE
    from app.correlation.engine import correlate
    from app.models.audit import AuditLog
    from app.models.correlation import DetectionEntity, DetectionLink, IncidentMember
    from app.models.detection import Detection
    from app.models.incident import Incident
    from app.services.incident_service import INCIDENT_THRESHOLD_SCORE

    for table in (DetectionLink, DetectionEntity, IncidentMember, Incident, AuditLog):
        db.query(table).delete()
    db.commit()
    then = {}
    for d in db.query(Detection).order_by(Detection.id).all():
        serious = d.risk_score.composite_score >= INCIDENT_THRESHOLD_SCORE or d.severity == "critical"
        if options is None:
            if serious:
                then[d.id] = {d.tactic}
            continue
        incident = correlate(d, d.risk_score, serious, db, replace(ACTIVE, **options))
        if incident:
            then[d.id] = set(incident.stages)
    if options is None:
        return {i: i for i in then}, then
    return dict(db.query(IncidentMember.detection_id, IncidentMember.incident_id).all()), then


def share_addresses(events):
    """Put customers, staff and single-address attackers behind a few shared addresses, like a mobile carrier does.
    The spray pool of C3 (203.0.113.0/24) keeps its own addresses."""
    return [e if e["source_ip"].startswith("203.0.113.") else
            {**e, "source_ip": f"192.0.2.{250 + int(e['source_ip'].rsplit('.', 1)[1]) % NAT_ADDRESSES}"} for e in events]


def attack_key(label):
    # Every copy of C6 misuses the same analyst account at the same time, so together they are one insider.
    return label["campaign_id"], 0 if label["campaign_id"] == "C6" else label["instance"]


def bcubed(truth, cluster):
    """Mean precision and recall over all alerts. truth, cluster: {alert: label}."""
    if not truth:
        return 1.0, 1.0, 1.0
    both, by_truth, by_cluster = Counter(), Counter(truth.values()), Counter(cluster.values())
    for a in truth:
        both[truth[a], cluster[a]] += 1
    n = len(truth)
    precision = sum(c * c / by_cluster[k] for (_, k), c in both.items()) / n
    recall = sum(c * c / by_truth[t] for (t, _), c in both.items()) / n
    return precision, recall, 2 * precision * recall / (precision + recall)


def score(dets, labels, start, incident_of, then):
    """All metrics of one run and one method."""
    truth, tactic, when = {}, {}, {}
    for d in dets:
        lab = labels[d["lab_id"]]
        truth[d["detection_id"]] = attack_key(lab) if lab["attack"] else ("false alert", d["detection_id"])
        tactic[d["detection_id"]], when[d["detection_id"]] = d["tactic"], d["time"]
    # An alert without an incident stands alone.
    cluster = {i: incident_of.get(i, f"alone {i}") for i in truth}
    p, r, f = bcubed(truth, cluster)
    real = {i: t for i, t in truth.items() if t[0] != "false alert"}
    attack_p = bcubed(real, {i: cluster[i] for i in real})[0] if real else 1.0
    members = defaultdict(list)
    for i, c in incident_of.items():
        members[c].append(truth[i])
    attacks = defaultdict(list)
    for i, t in truth.items():
        if t[0] != "false alert":
            attacks[t].append(i)
    per = []
    for (campaign, _), ids in attacks.items():
        groups = Counter(incident_of[i] for i in ids if i in incident_of)
        best = max(groups, key=groups.get) if groups else None
        inside = {tactic[i] for i in ids if incident_of.get(i) == best} if groups else set()
        first = min((when[i] for i in ids if i in then), default=None)
        chain = min((when[i] for i in ids if len(then.get(i, ())) > 1), default=None)
        per.append({"campaign": campaign, "alerts": len(ids), "incidents": len(groups), "in_best": groups[best] / len(ids) if groups else 0,
                    "tactics": len({tactic[i] for i in ids}), "stages": len(inside) / len({tactic[i] for i in ids}),
                    "first_h": None if first is None else (first - start[campaign, _]).total_seconds() / 3600,
                    "chain_h": None if chain is None else (chain - start[campaign, _]).total_seconds() / 3600})
    attack_only = [{t for t in m if t[0] != "false alert"} for m in members.values()]
    return {"precision": p, "attack_precision": attack_p, "recall": r, "f1": f, "alerts": len(truth), "incidents": len(members),
            "mixed": sum(len(a) > 1 for a in attack_only), "false_only": sum(not a for a in attack_only), "attacks": per}


def run_one(job):
    stream, speed, seed, methods = job
    campaigns, copies = STREAMS[stream]
    events, labels = build_stream(campaigns, speed, seed, instances=copies)
    if stream == "shared addresses":
        events = share_addresses(events)
    return {"stream": stream, "speed": speed, "seed": seed, "methods": group(events, labels, methods)}


def group(events, labels, methods):
    """Runs any labelled stream through the rules and groups its alerts with every method. Tickets and grouping of the engine are off meanwhile."""
    gc.disable()  # one job uses little memory, and collecting costs about a third of the time
    sys.path.insert(0, str(runner.ROOT / "backend"))
    from app.core.config import settings
    settings.CORRELATION_ENABLED = False  # grouped below, once per method
    import app.risk.engine
    assess, app.risk.engine.assess = app.risk.engine.assess, lambda *_, **__: None  # P4 is measured without the tickets that P5 adds
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            db, dets = runner.open_replay(events)
    finally:
        settings.CORRELATION_ENABLED, app.risk.engine.assess = True, assess
    from app.detection.attack_tags import ATTACK_TAGS
    time_of = {e["lab_id"]: e["timestamp"] for e in events}
    start = {}
    for e in events:
        lab = labels[e["lab_id"]]
        if lab["attack"]:
            start.setdefault(attack_key(lab), e["timestamp"])
    for d in dets:
        d["time"], d["tactic"] = time_of[d["lab_id"]], ATTACK_TAGS[d["rule_name"]].tactic
    db.expire_on_commit = False  # nobody else changes this database, so rows need not be read again after each commit
    out = {name: score(dets, labels, start, *regroup(db, options)) for name, options in methods.items()}
    db.close()
    gc.enable()
    gc.collect()
    return out


def cell(values, percent=True):
    d = t_interval(values) if percent else None
    if not percent:
        return f"{sum(values) / len(values):.1f}"
    return f"{100 * d['mean']:.1f}%" + (f" ({100 * d['ci95'][0]:.1f} to {100 * d['ci95'][1]:.1f})" if d["ci95"] else "")


def difference(xs):
    """Mean difference with a 95% t interval. t_interval() cannot be used: it clips to 0 to 1."""
    m, half = mean(xs), T95[len(xs) - 1] * stdev(xs) / len(xs) ** 0.5
    return f"{m:+.1f}" + (f" ({m - half:+.1f} to {m + half:+.1f})" if half else "")


def tune(runs, names):
    # A column without any alert (C7, slowest speed) says nothing about grouping.
    columns = [(s, sp) for s in STREAMS for sp in SPEEDS if any(r["methods"][names[0]]["alerts"] for r in runs if (r["stream"], r["speed"]) == (s, sp))]
    out = ["# Correlation: choosing the settings (P4.8)", "",
           "Development campaigns, seeds 1 to 5, the same streams for every setting. BCubed F1, mean over seeds. **Event-level lab only**; the author wrote the campaigns, the rules and the engine.",
           "One setting is changed at a time from 72 h and 2 shared weak entities (the row for 72 h). Selected by the mean over all columns.", "",
           "| Setting | " + " | ".join(f"{s}, {sp}" for s, sp in columns) + " | Mean | Incidents mixing attacks |",
           "|---|" + "---:|" * (len(columns) + 2)]
    for n in names:
        cols = [sum(r["methods"][n]["f1"] for r in runs if (r["stream"], r["speed"]) == (s, sp)) /
                sum((r["stream"], r["speed"]) == (s, sp) for r in runs) for s, sp in columns]
        out.append(f"| {n} | " + " | ".join(f"{c:.3f}" for c in cols) + f" | **{sum(cols) / len(cols):.4f}** | {sum(r['methods'][n]['mixed'] for r in runs)} |")
    return out


def final(runs, names, seeds):
    out = ["# Correlation against simpler methods (P4.6, P4.7)", "",
           f"Development campaigns, seeds {seeds[0]} to {seeds[-1]}, which were not used to choose the settings. Mean over seeds with a 95% t interval.", "",
           "- **Event-level lab only.** The author wrote the campaigns, the rules and the engine. The campaigns are the ones the settings were chosen on; only the seeds are new.",
           "- C2 and C4 are held out and were not run (P8.6).",
           "- Precision counts every false alert inside an incident as an error, even when it is the victim's own activity.",
           "- *Normal load*: every attacker has an address nobody else uses, which favours grouping by IP.",
           f"- *Shared addresses*: customers, staff and most attackers sit behind {NAT_ADDRESSES} shared addresses, as with a mobile carrier.",
           "- *Crowded*: two attacks of every kind at once on the same 60 customers, which is far worse than normal. The two insider copies use one account and count as one attack."]
    for s in STREAMS:
        out += ["", f"## {s}", "", "| Speed | Method | Alerts | Incidents | Alerts per incident | BCubed precision | Precision, attack alerts only | BCubed recall | F1 | Incidents mixing attacks, per run |",
                "|---|---|---:|---:|---:|---|---|---|---|---:|"]
        for sp in SPEEDS:
            rs = [r["methods"] for r in runs if (r["stream"], r["speed"]) == (s, sp)]
            if not any(r[FULL]["alerts"] for r in rs):
                out.append(f"| {sp} | no alerts, so nothing to group | | | | | | | | |")
                continue
            for n in names:
                m = [r[n] for r in rs]
                out.append(f"| {sp} | {n} | {cell([x['alerts'] for x in m], False)} | {cell([x['incidents'] for x in m], False)} | "
                           f"{sum(x['alerts'] for x in m) / sum(x['incidents'] for x in m):.1f} | {cell([x['precision'] for x in m])} | {cell([x['attack_precision'] for x in m])} | "
                           f"{cell([x['recall'] for x in m])} | {cell([x['f1'] for x in m])} | {cell([x['mixed'] for x in m], False)} |")
    out += ["", "## Full engine minus the simpler method, F1 in points", "",
            "Paired by seed, with a 95% t interval. An interval that includes 0 means no clear difference. Many comparisons are shown and none is corrected for that.", "",
            "| Stream | Speed | " + " | ".join(n for n in names if n != FULL) + " |", "|---|---|" + "---|" * (len(names) - 1)]
    for s in STREAMS:
        for sp in SPEEDS:
            rs = [r["methods"] for r in runs if (r["stream"], r["speed"]) == (s, sp)]
            if any(r[FULL]["alerts"] for r in rs):
                cols = []
                for n in names[:-1]:
                    cols.append(difference([100 * (r[FULL]["f1"] - r[n]["f1"]) for r in rs]))
                out.append(f"| {s} | {sp} | " + " | ".join(cols) + " |")
    out += ["", "## Per campaign, full engine (normal load and C7)", "",
            "\"Alerts in the best incident\" and \"stages shown\" say how complete the best incident of an attack is. Times are hours of simulated time after the attack began.", "",
            "| Campaign | Speed | Alerts | Incidents (before) | Incidents (now) | Alerts in the best incident | Detected tactics | Stages shown | First incident | Shown as a chain |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    rows = defaultdict(list)
    for r in runs:
        if r["stream"] in ("normal load", "C7"):
            for a, b in zip(r["methods"][FULL]["attacks"], r["methods"][ONE_PER_ALERT]["attacks"]):
                rows[a["campaign"], SPEEDS.index(r["speed"])].append((a, b))
    for (c, sp), pairs in sorted(rows.items()):
        a = [x for x, _ in pairs]
        times = [[x[k] for x in a if x[k] is not None] for k in ("first_h", "chain_h")]
        out.append(f"| {c} | {SPEEDS[sp]} | {mean([x['alerts'] for x in a]):.1f} | {mean([y['incidents'] for _, y in pairs]):.1f} | {mean([x['incidents'] for x in a]):.1f} | "
                   f"{mean([x['in_best'] for x in a]):.0%} | {mean([x['tactics'] for x in a]):.1f} | {mean([x['stages'] for x in a]):.0%} | "
                   + " | ".join(f"{mean(t):.2f} h ({len(t)}/{len(a)})" if t else "never" for t in times) + " |")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["tune", "final"])
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    if a.mode == "tune":
        seeds = range(1, 6)  # every setting is compared on the same streams, so few seeds are enough
        methods = {f"window {w} h": {"window_hours": w, "weak_merge_entities": 2} for w in WINDOWS}
        methods |= {f"merge at {k} shared weak entities": {"window_hours": 72, "weak_merge_entities": k} for k in MERGES if k != 2}
    else:
        seeds, methods = range(11, 21), METHODS
    jobs = [(s, sp, seed, methods) for s in sorted(STREAMS, key=lambda s: -STREAMS[s][1]) for sp in SPEEDS for seed in seeds]
    with ProcessPoolExecutor(a.workers, mp_context=mp.get_context("spawn")) as ex:
        runs = list(ex.map(run_one, jobs))
    lines = tune(runs, list(methods)) if a.mode == "tune" else final(runs, list(methods), seeds)
    name = "correlation_tuning" if a.mode == "tune" else "correlation"
    (RESULTS / f"{name}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (RESULTS / f"{name}.json").write_text(json.dumps({"git_sha": git_sha(), "seeds": list(seeds), "methods": methods, "runs": runs}) + "\n", encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
