"""Compare windows and thresholds of the password-spraying rule on development campaign C3 (P3.6).

  backend\\.venv-win\\Scripts\\python -m lab.spraying_thresholds

Replays only the login events of each stream through the real rule. Writes lab/results/spraying_thresholds.md.
"""
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from lab.clock import PROFILES
from lab.generate import build_stream
from lab.multiseed import t_interval

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "lab" / "results" / "spraying_thresholds.md"
SPEEDS = sorted(PROFILES, key=PROFILES.get)
SETTINGS = [(h, n) for h in (1, 24, 72) for n in (3, 5, 8)]
SEEDS = range(1, 11)


def run_one(job):
    """Returns {(hours, min_users): (spray events detected, spray events, benign failed logins flagged, benign failed logins)}."""
    speed, seed = job
    sys.path.insert(0, str(ROOT / "backend"))
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.core.database import Base
    import app.models  # noqa: F401
    from app.detection.rules import password_spraying as rule
    from app.models.telemetry import SecurityEvent

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    events, labels = build_stream(["C3"], speed, seed)
    rows = [(SecurityEvent(timestamp=e["timestamp"], source=e["source"], event_type=e["event_type"], username=e["username"],
                           source_ip=e["source_ip"], resource=e["resource"]), labels[e["lab_id"]])
            for e in events if e["event_type"] in ("login_failed", "login_success")]
    # The rule only looks back from the event's own timestamp, so all rows can be stored first.
    db.add_all(r for r, _ in rows)
    db.commit()
    failed = [(r, lab) for r, lab in rows if r.event_type == "login_failed"]
    out = {}
    for hours, users in SETTINGS:
        rule.WINDOW_HOURS, rule.MIN_USERS_PER_IP = hours, users
        hits = [(lab["attack"], rule.evaluate_password_spraying(r, db) is not None) for r, lab in failed]
        out[hours, users] = (sum(a and h for a, h in hits), sum(a for a, _ in hits),
                             sum(h and not a for a, h in hits), sum(not a for a, _ in hits))
    return out


def main():
    jobs = [(sp, s) for sp in SPEEDS for s in SEEDS]
    with ProcessPoolExecutor(4) as ex:
        results = dict(zip(jobs, ex.map(run_one, jobs)))
    lines = ["# Password-spraying thresholds on C3", "",
             f"Share of C3 spray events detected by the spraying rule alone: mean over {len(SEEDS)} seeds (95% t interval).", "",
             "- Event-level lab only, development campaign. The author wrote both the campaign and the rule.",
             "- In this lab every customer has their own IP, so the benign column says nothing about shared addresses (offices, mobile carriers).", "",
             "| Window | Min. users per IP | " + " | ".join(SPEEDS) + " | Benign failed logins flagged |", "|---|---|" + "---|" * (len(SPEEDS) + 1)]
    for key in SETTINGS:
        cells = []
        for sp in SPEEDS:
            d = t_interval([results[sp, s][key][0] / results[sp, s][key][1] for s in SEEDS])
            cells.append(f"{d['mean']:.1%}" + (f" ({d['ci95'][0]:.1%} to {d['ci95'][1]:.1%})" if d["ci95"] else ""))
        flagged, total = (sum(results[j][key][i] for j in jobs) for i in (2, 3))
        lines.append(f"| {key[0]} h | {key[1]} | " + " | ".join(cells) + f" | {flagged}/{total} |")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
