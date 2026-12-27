"""Entry point.  Examples (from the repo root):
  backend\\.venv-win\\Scripts\\python -m lab.run_campaigns --campaigns C1 C3 C5 C6 --speed fast --seed 1 --replay offline
  backend\\.venv-win\\Scripts\\python -m lab.run_campaigns --campaigns all --speed low-and-slow --noise-ratio 10 --seed 2
  backend\\.venv-win\\Scripts\\python -m lab.run_campaigns --campaigns S1 S2 --replay live --token <jwt>   (backend must run)
Output goes to lab/out/<run_id>/ : events.jsonl, labels.json, manifest.json, and (if replayed) detections.json, coverage.json, coverage.md.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from lab import coverage as cov
from lab import labels as lbl
from lab import holdout, runner
from lab.clock import PROFILES
from lab.generate import build_stream

OUT = Path(__file__).resolve().parent / "out"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaigns", nargs="+", default=["all"], help="ids like C1 S2, or 'all' (every campaign except the held-out ones)")
    ap.add_argument("--include-held-out", action="store_true", help="allow C2 and C4: baseline or final run only, never while tuning")
    ap.add_argument("--speed", choices=sorted(PROFILES), default="fast")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--noise-ratio", type=float, default=5.0, help="benign events per attack event")
    ap.add_argument("--instances", type=int, default=1)
    ap.add_argument("--replay", choices=["none", "offline", "live"], default="none")
    ap.add_argument("--api", default="http://127.0.0.1:8000/api/v1")
    ap.add_argument("--token", default=None)
    ap.add_argument("--no-reset", action="store_true", help="live only: keep existing rows (default is to reset event tables first)")
    ap.add_argument("--until-now", action="store_true", help="move all times so that the last event is now, for a demo in the console; otherwise they start in March 2026")
    ap.add_argument("--run-id", default=None)
    a = ap.parse_args(argv)

    try:
        camps = holdout.resolve(a.campaigns, a.include_held_out)
    except ValueError as e:
        ap.error(str(e))
    events, labels = build_stream(camps, a.speed, a.seed, a.noise_ratio, a.instances)
    if a.until_now:
        moved = datetime.now(timezone.utc) - max(e["timestamp"] for e in events)
        events = [{**e, "timestamp": e["timestamp"] + moved} for e in events]
    run_id = a.run_id or f"{'-'.join(camps) if len(camps) < 4 else 'set'}_{a.speed}_seed{a.seed}"
    out_dir = OUT / run_id
    args = {"campaigns": camps, "speed": a.speed, "seed": a.seed, "noise_ratio": a.noise_ratio, "instances": a.instances, "until_now": a.until_now}
    manifest = lbl.write_run(out_dir, events, labels, args)
    print(f"[lab] {manifest['n_events']} events ({manifest['n_attack_events']} attack, {manifest['n_benign_events']} benign) -> {out_dir}")

    if a.replay in ("offline", "live"):
        if a.replay == "offline":
            dets, incidents = runner.replay_offline(events)
        else:
            if not a.no_reset:
                runner.reset_live_db()
                print("[lab] live database reset (event-derived tables only; users and seed data kept)")
            dets, incidents = runner.replay_live(events, a.api, a.token)
        (out_dir / "detections.json").write_text(json.dumps({"detections": dets, "incidents": incidents}, indent=1) + "\n")
        c = cov.coverage(events, labels, dets)
        (out_dir / "coverage.json").write_text(json.dumps(c, indent=1) + "\n")
        md = cov.to_markdown(c, a.speed)
        (out_dir / "coverage.md").write_text(md, encoding="utf-8")
        print(f"[lab] {a.replay} replay: {len(dets)} detections, {incidents} incidents\n")
        print(md)


if __name__ == "__main__":
    main()
