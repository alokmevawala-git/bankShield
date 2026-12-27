"""Does the public alert dataset AIT-ADS fit our alert grouping? A feasibility check, NOT the evaluation.

  backend/.venv-win/Scripts/python -I eval/ait_ads_fit.py counts   all scenarios: counts only, nothing is grouped
  backend/.venv-win/Scripts/python -I eval/ait_ads_fit.py try      grouping, russellmitchell only

Only russellmitchell may be grouped here. The other scenarios stay unseen until a frozen final run.
Data (not in git): Landauer et al., arXiv 2308.12627, Zenodo 8263181, CC BY 4.0, in eval/external/raw/ait_ads. Labels for each alert:
alerts_csv/alerts_csv.zip of github.com/ait-aecid/alert-data-set (commit ce927dd, GPL-3.0), in eval/external/raw/ait_ads_labels.
Reasons and results: improvement/AIT_ADS_FIT.md.
"""
import csv
import gc
import io
import json
import multiprocessing as mp
import re
import sys
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "eval" / "external" / "raw" / "ait_ads"
LABELS = ROOT / "eval" / "external" / "raw" / "ait_ads_labels" / "alerts_csv.zip"
TRY = "russellmitchell"
QUIET = 60  # seconds: the same alert again within this time is a repetition
CLEAN_UP = 500  # alerts between two clean-ups of the memory
SYSTEM_ACCOUNTS = {"root", "www-data"}  # exist on every machine, so sharing them says nothing
ADDRESS = re.compile(r"^(\d+\.\d+\.\d+\.\d+) |\[client (\d+\.\d+\.\d+\.\d+)|(?:from|rip=|rhost=) ?(\d+\.\d+\.\d+\.\d+)")
USER = re.compile(r"user=<([^>]+)>|acct=\"([^\"]+)\"|for user (\S+)|Successful su for (\S+)|sudo: +(\S+) :")


def windows():
    found = defaultdict(list)
    with open(RAW / "labels.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            found[r["scenario"]].append((r["attack"], float(r["start"]), float(r["end"])))
    return found


def first(pattern, text):
    m = pattern.search(text)
    return next((g for g in m.groups() if g), None) if m else None


def read(archive, scenario):
    """All alerts of a scenario by time. `ip`, `user`: only from the fields. `raw_ip`, `raw_user`: also from the log line inside the alert."""
    rows = []
    for line in archive.open(f"{scenario}_wazuh.json"):
        o = json.loads(line)
        d, rule = o.get("data", {}), o["rule"]
        user = str(d.get("srcuser") or d.get("dstuser") or "").strip("<>").rsplit(":", 1)[-1]
        rows.append({"time": datetime.fromisoformat(o["@timestamp"].replace("Z", "+00:00")).timestamp(), "tool": "suricata" if "alert" in d else "wazuh",
                     "rule": rule["description"], "level": int(rule["level"]), "priority": int(d["alert"]["severity"]) if "alert" in d else None, "file": o.get("location"), "groups": rule.get("groups", []), "tactics": rule.get("mitre", {}).get("tactic", []),
                     "host": o["agent"]["ip"], "ip": d.get("srcip") or d.get("src_ip"), "user": user or None, "log": o.get("full_log", "")})
    for line in archive.open(f"{scenario}_aminer.json"):
        o = json.loads(line)
        rows.append({"time": float(o["LogData"]["Timestamps"][0]), "tool": "aminer", "rule": o["AnalysisComponent"]["AnalysisComponentName"], "level": None, "groups": [],
                     "tactics": [], "host": o["AMiner"]["ID"], "ip": None, "user": None, "log": " ".join(map(str, o["LogData"]["RawLogData"]))})
    for r in rows:
        log = r.pop("log")
        r["raw_ip"], r["raw_user"] = r["ip"] or first(ADDRESS, log), r["user"] or first(USER, log)
        for k in ("user", "raw_user"):
            if r[k] in SYSTEM_ACCOUNTS:
                r[k] = None
    rows.sort(key=lambda r: r["time"])
    return rows


def label(rows, scenario, phases):
    """`step`: the attack step the authors give this very alert, or None. `unknown`: no label, but inside an attack window and more than twice as
    frequent there as at that time of day on the days before. Such alerts may belong to the attack, so they are not scored."""
    with zipfile.ZipFile(LABELS) as z, z.open(f"alerts_csv/{scenario}_alerts.txt") as f:
        given = {(int(float(r["time"])), r["name"], r["ip"]): r["event_label"] for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8"))}
    kind = lambda r: (r["rule"], r["host"])
    for r in rows:
        step = given[int(r["time"]), ("Wazuh: " if r["tool"] == "wazuh" else "") + r["rule"], r["host"]]  # an alert without its label must crash
        r["step"], r["unknown"] = None if step == "-" else step, False
        r["window"] = next((a for a, s, e in phases if s <= r["time"] < e), None)
    begin = min(s for _, s, _ in phases)
    for a, s, e in phases:
        now = Counter(kind(r) for r in rows if r["window"] == a)
        days = [d for d in range(1, 8) if e + 1800 - d * 86400 < begin and s - 1800 - d * 86400 >= rows[0]["time"]]
        before = Counter(kind(r) for r in rows for d in days if s - 1800 <= r["time"] + d * 86400 < e + 1800)
        for r in rows:
            if r["window"] == a and not r["step"]:
                r["unknown"] = not days or now[kind(r)] > 2 * before[kind(r)] / len(days) * (e - s) / (e - s + 3600)


def without_repeats(rows):
    last, kept = {}, []
    for r in rows:
        key = (r["rule"], r["host"], r["raw_ip"], r["raw_user"])  # no label may be used here
        if key not in last or r["time"] - last[key] > QUIET:
            kept.append(r)
        last[key] = r["time"]
    return kept


def count_one(scenario):
    with zipfile.ZipFile(RAW / "ait_ads.zip") as archive:
        rows = read(archive, scenario)
    phases = windows()[scenario]
    label(rows, scenario, phases)
    kept = without_repeats(rows)
    n, attack = len(rows), [r for r in rows if r["step"]]
    few = [r for r in kept if r["step"]]
    return (f"| {scenario} | {n:,} | {sum(bool(r['ip']) for r in rows) / n:.0%} | {sum(bool(r['user']) for r in rows) / n:.1%} | {sum(bool(r['window']) for r in rows):,} | {len(attack):,} | "
            f"{sum(not r['window'] for r in attack):,} | {sum(r['unknown'] for r in rows):,} | {len(kept):,} | {len(few):,} | {len({r['step'] for r in few})} | {sum(bool(r['raw_ip']) for r in few) / len(few):.0%} |")


def counts(archive):
    print("| Scenario | Alerts | Source address | User | In attack windows | Labelled attack | of these outside the windows | Unknown | After joining repeats | Attack alerts then | Steps with alerts | Attack alerts with an address (log line) |\n|---|" + "---:|" * 11)
    with ProcessPoolExecutor(4, mp_context=mp.get_context("spawn")) as pool:  # a large scenario needs a few GB
        for line in pool.map(count_one, windows()):
            print(line, flush=True)


# ---------------------------------------------------------------- grouping
def engine(rows, raw, config):
    """The real grouping code on an empty in-memory database. Every alert may open an incident."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    import app.models.ips  # noqa: F401
    from app.core.database import Base
    from app.correlation.engine import correlate
    from app.detection.attack_tags import ATTACK_TAGS
    from app.models.correlation import IncidentMember
    from app.models.detection import Detection
    from app.models.telemetry import SecurityEvent

    bind = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind)
    db = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)()
    risk, ids = SimpleNamespace(severity_label="MEDIUM", composite_score=0.0), []
    for r in rows:
        ip, user = (r["raw_ip"], r["raw_user"]) if raw else (r["ip"], r["user"])
        ip = ip or "unknown"  # the column may not be empty; normalize_ip() never links this value
        kind = "login_success" if "authentication_success" in r["groups"] else "login_failed" if "authentication_failed" in r["groups"] else "alert"
        if len(r["tactics"]) == 1:  # several tactics for one rule: unknown which one
            ATTACK_TAGS[r["rule"][:100]] = SimpleNamespace(tactic=r["tactics"][0].lower().replace(" ", "-"), technique=None)
        event = SecurityEvent(timestamp=datetime.fromtimestamp(r["time"], timezone.utc), source=r["tool"], event_type=kind, username=user, source_ip=ip,
                              resource=r["host"], severity="medium", metadata_json={"host": r["host"]})
        db.add(event)
        db.flush()
        d = Detection(event_id=event.id, rule_name=r["rule"][:100], description=r["rule"], severity="medium", confidence_score=0.5)
        db.add(d)
        db.flush()
        correlate(d, risk, True, db, config)
        ids.append(d.id)
        db.expunge_all()
        if len(ids) % CLEAN_UP == 0:
            gc.collect()  # the callers switch the automatic collection off; without this a long run needs 10 GB for each process (I44)
    member = dict(db.query(IncidentMember.detection_id, IncidentMember.incident_id).all())
    db.close()
    return [member[i] for i in ids]


def silence(rows, key, gap):
    """Simple method: alerts with the same key belong together until nothing happens for `gap` seconds."""
    last, number, out = {}, Counter(), []
    for i, r in enumerate(rows):
        k = key(r)
        if k is None:
            out.append(("alone", i))
            continue
        if k in last and r["time"] - last[k] > gap:
            number[k] += 1
        last[k] = r["time"]
        out.append((k, number[k]))
    return out


def score(rows, cluster):
    """BCubed over the labelled attack alerts (one attack), every step with the same weight, and the best incident for the attack."""
    known = [(r["step"], c) for r, c in zip(rows, cluster) if not r["unknown"]]
    size, attack, step = Counter(c for _, c in known), Counter(), defaultdict(list)
    for s, c in known:
        if s:
            attack[c] += 1
            step[s].append(c)
    total = sum(attack.values())
    def mean(f):
        return sum(sum(map(f, cs)) / len(cs) for cs in step.values()) / len(step)
    p, r = mean(lambda c: attack[c] / size[c]), mean(lambda c: attack[c] / total)
    covered = {c: sum(c in cs for cs in step.values()) for c in attack}
    best = max(attack, key=lambda c: (covered[c], attack[c]))
    plain_p, plain_r = sum(n * n / size[c] for c, n in attack.items()) / total, sum(n * n for n in attack.values()) / total ** 2
    return {"incidents": len(set(cluster)), "attack": len(attack), "precision": p, "recall": r, "f1": 2 * p * r / (p + r), "plain_f1": 2 * plain_p * plain_r / (plain_p + plain_r),
            "phases": f"{covered[best]} of {len(step)}", "best_size": size[best], "best_ordinary": size[best] - attack[best]}


def run(job):
    """One method, in a process of its own: (name, metrics, seconds)."""
    name, rows, method, raw = job
    start = time.perf_counter()
    sys.path.insert(0, str(ROOT / "backend"))
    from app.correlation.config import V1, V2
    gc.disable()  # as in lab/correlation_eval.py
    config = {"address": replace(V1, kinds=("event", "ip"), use_strength=False, use_tactic_order=False), "V1": V1, "V2": V2}[method]
    return name, score(rows, engine(rows, raw, config)), time.perf_counter() - start


def attempt(archive):
    everything = read(archive, TRY)
    label(everything, TRY, windows()[TRY])
    rows = without_repeats(everything)
    print(f"{TRY}: {len(everything):,} alerts, {len(rows):,} after joining repeats within {QUIET} s\n")
    print("| Step | Labelled alerts | After joining repeats | with address field | with address in the log line | with user |\n|---|" + "---:|" * 5)
    for a in dict.fromkeys(r["step"] for r in everything if r["step"]):
        kept = [r for r in rows if r["step"] == a]
        print(f"| {a} | {sum(r['step'] == a for r in everything):,} | {len(kept)} | " + " | ".join(str(sum(bool(r[k]) for r in kept)) for k in ("ip", "raw_ip", "raw_user")) + " |")
    print(f"\nUnknown (not scored): {sum(r['unknown'] for r in rows)}. Ordinary: {sum(not r['unknown'] and not r['step'] for r in rows):,}")
    simple = {"one incident per alert": list(range(len(rows))),
              "time only, 15 min silence": silence(rows, lambda r: "all", 900),
              "same machine, 1 h silence": silence(rows, lambda r: r["host"], 3600),
              "same machine, 72 h silence": silence(rows, lambda r: r["host"], 72 * 3600),
              "same address, 1 h silence (log line)": silence(rows, lambda r: r["raw_ip"], 3600)}
    results = [(name, score(rows, cluster), 0) for name, cluster in simple.items()]
    jobs = [(f"{name} ({'log line' if raw else 'fields only'})", rows, method, raw) for raw in (False, True)
            for name, method in (("same address, 72 h", "address"), ("version 1", "V1"), ("version 2", "V2"))]
    print("\n| Method | Incidents | with attack alerts | Precision | Recall | F1, steps equal | F1, alerts equal | Steps in best incident | Alerts in it | of these ordinary | Seconds |\n|---|" + "---:|" * 10)
    with ProcessPoolExecutor(6, mp_context=mp.get_context("spawn")) as pool:
        for name, m, seconds in chain(results, pool.map(run, jobs)):
            print(f"| {name} | {m['incidents']} | {m['attack']} | {m['precision']:.0%} | {m['recall']:.0%} | {m['f1']:.0%} | {m['plain_f1']:.0%} | {m['phases']} | {m['best_size']} | {m['best_ordinary']} | {seconds:.0f} |", flush=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    with zipfile.ZipFile(RAW / "ait_ads.zip") as z:
        {"counts": counts, "try": attempt}[sys.argv[1]](z)
