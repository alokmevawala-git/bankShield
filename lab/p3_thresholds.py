"""Compare settings of the structuring rule on campaign C7 (P3.7) and of the insider rule on campaign C6 (P3.8).

  backend\\.venv-win\\Scripts\\python -m lab.p3_thresholds

Development data only. Replays the relevant events of each stream through the real rules, one signal at a time.
Writes lab/results/p3_thresholds.md.
"""
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from lab import holdout
from lab.clock import PROFILES
from lab.generate import build_stream
from lab.multiseed import t_interval

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "lab" / "results" / "p3_thresholds.md"
SPEEDS = sorted(PROFILES, key=PROFILES.get)
SEEDS = range(1, 11)
NEVER = float("inf")

# (signal, attack step it targets, label, constants to set; the other signal is switched off)
SPLIT = [("split_transfers", f"from {near:,}, {n} transfers, {h} h",
          {"NEAR_LIMIT": near, "MIN_TRANSFERS": n, "WINDOW_HOURS": h, "MIN_SENDERS": NEVER})
         for near in (5000, 8000, 9000) for n in (3, 5) for h in (24, 168)]
FAN_IN = [("mule_fan_in", f"{n} senders, {h} h", {"MIN_SENDERS": n, "WINDOW_HOURS": h, "MIN_TRANSFERS": NEVER})
          for n in (3, 5, 8) for h in (24, 168)]
RECORDS = [("bulk_access", f"{n:,} records, {h} h", {"MIN_RECORDS": n, "RECORDS_WINDOW_HOURS": h, "MIN_RESOURCES": NEVER})
           for n in (500, 1000, 2000, 5000) for h in (24,)]
RESOURCES = [("bulk_access", f"{n} resources, {h} h", {"MIN_RESOURCES": n, "RESOURCES_WINDOW_HOURS": h, "MIN_RECORDS": NEVER})
             for n in (10, 20, 25, 30, 40) for h in (1, 24)]
PARTS = {
    "C7": (["C7"], ("funds_transferred",), "structuring", "evaluate_structuring", SPLIT + FAN_IN),
    "C6": (holdout.development_ids(), ("data_access", "data_export"), "insider_bulk_access", "evaluate_insider_bulk_access",
           RECORDS + RESOURCES),
    "C6 without attack": (holdout.development_ids(), ("data_access", "data_export"), "insider_bulk_access", "evaluate_insider_bulk_access",
           RECORDS + RESOURCES),
}


def run_one(job):
    """Returns {setting label: (step events detected, step events, benign flagged by kind, benign events by kind)}."""
    part, speed, seed = job
    campaigns, types, module, function, settings = PARTS[part]
    sys.path.insert(0, str(ROOT / "backend"))
    from importlib import import_module

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.core.database import Base
    import app.models  # noqa: F401
    from app.models.telemetry import SecurityEvent

    rule = import_module(f"app.detection.rules.{module}")
    defaults = dict(vars(rule))
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    events, labels = build_stream(campaigns, speed, seed)
    rows = [(SecurityEvent(timestamp=e["timestamp"], source=e["source"], event_type=e["event_type"], username=e["username"],
                           source_ip=e["source_ip"], resource=e["resource"], metadata_json=e["metadata"]), labels[e["lab_id"]])
            for e in events if e["event_type"] in types and not (part.endswith("without attack") and labels[e["lab_id"]]["attack"])]
    # The rules only look back from the event's own timestamp, so all rows can be stored first.
    db.add_all(r for r, _ in rows)
    db.commit()
    out = {}
    for step, label, constants in settings:
        for name in ("NEAR_LIMIT", "MIN_TRANSFERS", "WINDOW_HOURS", "MIN_SENDERS", "MIN_RECORDS", "RECORDS_WINDOW_HOURS",
                     "MIN_RESOURCES", "RESOURCES_WINDOW_HOURS"):
            if name in defaults:
                setattr(rule, name, constants.get(name, defaults[name]))
        hits = [(lab, getattr(rule, function)(r, db) is not None) for r, lab in rows]
        out[label] = (sum(h for lab, h in hits if lab.get("step_id") == step), sum(lab.get("step_id") == step for lab, _ in hits),
                      Counter(lab["kind"] for lab, h in hits if h and not lab["attack"]),
                      Counter(lab["kind"] for lab, _ in hits if not lab["attack"]))
    return out


def table(title, part, settings, results):
    clean = f"{part} without attack"
    lines = ["", f"## {title}", "", "| Setting | " + " | ".join(SPEEDS) + " | Benign events flagged, all speeds |"
             + (" The same with the attack removed |" if clean in PARTS else ""),
             "|---|" + "---|" * (len(SPEEDS) + 1 + (clean in PARTS))]
    for _, label, _ in settings:
        cells = []
        for sp in SPEEDS:
            d = t_interval([results[part, sp, s][label][0] / results[part, sp, s][label][1] for s in SEEDS])
            cells.append(f"{d['mean']:.1%}" + (f" ({d['ci95'][0]:.1%} to {d['ci95'][1]:.1%})" if d["ci95"] else ""))
        flagged, total = (sum((results[part, sp, s][label][i] for sp in SPEEDS for s in SEEDS), Counter()) for i in (2, 3))
        benign = ", ".join(f"{k} {flagged[k]}/{total[k]}" for k in sorted(total))
        row = f"| {label} | " + " | ".join(cells) + f" | {benign} |"
        if clean in PARTS:
            f, t = (sum(sum(results[clean, sp, s][label][i].values()) for sp in SPEEDS for s in SEEDS) for i in (2, 3))
            row += f" {f}/{t} |"
        lines.append(row)
    return lines


def main():
    jobs = [(p, sp, s) for p in PARTS for sp in SPEEDS for s in SEEDS]
    with ProcessPoolExecutor(4) as ex:
        results = dict(zip(jobs, ex.map(run_one, jobs)))
    lines = ["# Thresholds of the structuring and insider rules", "",
             f"Share of the targeted step's events detected by one signal alone: mean over {len(SEEDS)} seeds (95% t interval).", "",
             "- Event-level lab only, development campaigns C7 and C6. The author wrote both the campaigns and the rules.",
             "- The first events of an attack are always missed, because each signal needs several events before it can fire.",
             "- `school-fees` has the same shape as mule fan-in on purpose. `analyst-work` is the same account that the insider misuses."]
    lines += table("Structuring (C7, split_transfers)", "C7", SPLIT, results)
    lines += table("Mule fan-in (C7, mule_fan_in)", "C7", FAN_IN, results)
    lines += table("Insider: records read (C6, bulk_access)", "C6", RECORDS, results)
    lines += table("Insider: distinct resources, no record count needed (C6, bulk_access)", "C6", RESOURCES, results)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
