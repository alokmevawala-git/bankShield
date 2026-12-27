"""Correlate a live attack run with what BankShield actually detected, and compare it to the event-level lab.

This closes the loop for step 2b.8: `attacks.run` records what the attacker did (ground truth); the demo bank turns
each request into one BankShield security event; BankShield's real rules raise detections. Here we join detections
back to the attacker's labelled steps and measure coverage, then put it beside lab/results/multiseed_baseline.json.

Correlation is exact and assumes a freshly reset BankShield database (deploy/*/reset.{sh,ps1}) so every event in the
table comes from this one campaign: each attacker request produces exactly one event (demobank/events.py), sent in
order, so an event is matched to the attacker action with the same (source_ip, method, path). Nothing here invents a
detection; it only reads the detections table.

Usage (per campaign, DB already holds only this campaign's events):
  python -m attacks.correlate --run attacks/out/<run_id> --accumulate attacks/out/live.json
Then render the comparison once all campaigns are in the accumulator:
  python -m attacks.correlate --emit attacks/out/live.json --baseline lab/results/multiseed_baseline.json \
      --out attacks/results/live_vs_event.md
"""
import argparse
import json
import sys
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HELD_OUT = ("C2", "C4")


def _snapshot(engine, settle=20.0):
    """Read events, detections and incidents once the asynchronous event sender has drained.

    The demo bank sends events on a background thread, so after an attack finishes a few may still be in flight.
    Wait until the security_events count is stable for two reads before snapshotting.
    """
    from sqlalchemy import text
    prev, stable_since = -1, None
    deadline = time.time() + settle + 60
    while True:
        with engine.connect() as c:
            n = c.execute(text("SELECT count(*) FROM security_events")).scalar()
        if n == prev:
            if stable_since is None:
                stable_since = time.time()
            elif time.time() - stable_since >= 3:
                break
        else:
            stable_since = None
        if time.time() > deadline:
            break
        prev = n
        time.sleep(1.0)
    with engine.connect() as c:
        events = [dict(r) for r in c.execute(text(
            "SELECT id, source_ip, username, resource, event_type, severity, metadata "
            "FROM security_events ORDER BY id")).mappings().all()]
        dets = c.execute(text(
            "SELECT d.event_id, d.rule_name, d.severity, r.composite_score "
            "FROM detections d LEFT JOIN risk_scores r ON r.detection_id = d.id ORDER BY d.id")).all()
        incidents = c.execute(text("SELECT count(*) FROM incidents WHERE merged_into_id IS NULL")).scalar()
    return events, dets, incidents


def _method(meta):
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:
            meta = {}
    return (meta or {}).get("method")


def correlate(run_dir, engine, settle=20.0):
    """Join one campaign's attacker labels to BankShield's detections. Returns a result dict for the accumulator."""
    run_dir = Path(run_dir)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    actions = [json.loads(line) for line in (run_dir / "labels.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    events, dets, incidents = _snapshot(engine, settle)

    # Greedy, order-preserving match on (source_ip, method, path). Actions within one step share a key and are
    # interchangeable for step-level coverage, so first-in-first-out is correct.
    pool = defaultdict(deque)
    for idx, a in enumerate(actions):
        pool[(a["source_ip"], a["method"], a["path"])].append(idx)
    det_by_event = defaultdict(list)
    for event_id, rule, sev, risk in dets:
        det_by_event[event_id].append((rule, sev, None if risk is None else float(risk)))

    steps = {}  # (campaign, step, tactic) -> aggregates

    def _step(a):
        return steps.setdefault((a["campaign"], a["step"], a["tactic"]),
                                {"actions": 0, "events": 0, "detected_events": 0, "rules": Counter()})
    for a in actions:
        _step(a)["actions"] += 1

    unmatched_events = 0
    rules_fired = Counter()
    risks = []
    for ev in events:
        key = (ev["source_ip"], _method(ev["metadata"]), ev["resource"])
        dq = pool.get(key)
        if not dq:
            unmatched_events += 1
            continue
        a = actions[dq.popleft()]
        s = _step(a)
        s["events"] += 1
        ds = det_by_event.get(ev["id"], [])
        if ds:
            s["detected_events"] += 1
            for rule, _sev, risk in ds:
                s["rules"][rule] += 1
                rules_fired[rule] += 1
                if risk is not None:
                    risks.append(risk)
    unmatched_actions = sum(len(v) for v in pool.values())

    step_rows = [{"campaign": c, "step": st, "tactic": tac, **v, "rules": dict(v["rules"])}
                 for (c, st, tac), v in sorted(steps.items())]
    tot_events = sum(r["events"] for r in step_rows)
    det_events = sum(r["detected_events"] for r in step_rows)
    n_steps = len(step_rows)
    det_steps = sum(1 for r in step_rows if r["detected_events"] > 0)
    campaigns = summary.get("campaigns", [])
    return {
        "campaign": campaigns[0] if len(campaigns) == 1 else "+".join(campaigns),
        "held_out": bool(set(campaigns) & set(HELD_OUT)),
        "target": summary.get("target"), "hardened": summary.get("hardened"),
        "total_requests": len(actions), "total_events": tot_events, "detections": len(dets),
        "incidents": incidents, "unmatched_events": unmatched_events, "unmatched_actions": unmatched_actions,
        "event_rate": (det_events / tot_events) if tot_events else 0.0,
        "step_rate": (det_steps / n_steps) if n_steps else 0.0,
        "steps_detected": det_steps, "steps_total": n_steps,
        "any_detection": det_steps > 0,
        "rules_fired": dict(rules_fired), "max_risk": max(risks) if risks else None,
        "steps": step_rows,
    }


def _baseline_fast(baseline_path):
    """campaign -> {event_rate, step_rate, any_runs, seeds} at speed 'fast' from the multi-seed baseline."""
    data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    out = {}
    for row in data["summary"]["campaigns"]:
        if row["speed"] != "fast":
            continue
        out[row["campaign"]] = {"event_rate": row["event_rate"]["mean"], "step_rate": row["step_rate"]["mean"],
                                "any_runs": row["runs_with_any_detection"], "seeds": row["seeds"]}
    return out


def render(acc, baseline_path):
    base = _baseline_fast(baseline_path) if baseline_path and Path(baseline_path).exists() else {}
    runs = sorted(acc["runs"], key=lambda r: r["campaign"])
    hardened = any(r.get("hardened") for r in runs)
    out = ["# Live vs event-level detection (step 2b.8)", "",
           "Live red-team campaigns driven over **real HTTP sockets** against the deliberately vulnerable demo bank, "
           "inside the isolated Ubuntu VM. Each request became one BankShield security event through the real "
           "ingestion endpoint and detection rules; the rows below join BankShield's detections back to the "
           "attacker's ground-truth steps and set them beside the offline event-level baseline "
           "(`lab/results/multiseed_baseline.json`, speed *fast*).", "",
           "- **This is a live attack on a demo application, not the event-level lab.** The demo bank is the only "
           "target; it runs " + ("**hardened**" if hardened else "**vulnerable** (`DEMOBANK_HARDENED=false`)") + ".",
           "- One live run per campaign on a freshly reset database, so every event is attacker traffic. The live "
           "run carries **no benign stream**, so it measures detection coverage only, not the false-positive rate "
           "(see the baseline for that).",
           "- Live rates are a single run (no confidence interval). \"Events detected\" denominators differ between "
           "the two columns \u2014 live counts the bank's own events, the baseline counts generated events \u2014 so "
           "read the comparison as *do the same rules fire and the same steps get caught*, not as equal percentages.",
           ""]
    out += ["| Campaign | Held out | Live steps detected | Live events detected | Live any detection | "
            "Event-lab steps (fast) | Event-lab events (fast) | Rules fired live |",
            "|---|:---:|---:|---:|:---:|---:|---:|---|"]
    for r in runs:
        b = base.get(r["campaign"], {})
        bstep = f"{b['step_rate']:.0%}" if b else "\u2014"
        bevent = f"{b['event_rate']:.0%}" if b else "\u2014"
        rules = ", ".join(sorted(r["rules_fired"])) or "**none**"
        out.append(f"| {r['campaign']} | {'yes' if r['held_out'] else ''} | "
                   f"{r['steps_detected']}/{r['steps_total']} ({r['step_rate']:.0%}) | "
                   f"{r['event_rate']:.0%} | {'yes' if r['any_detection'] else '**no**'} | "
                   f"{bstep} | {bevent} | {rules} |")
    out += ["", "## Per-campaign steps", ""]
    for r in runs:
        risk = f", max risk {r['max_risk']:.0f}" if r.get("max_risk") is not None else ""
        out += [f"### {r['campaign']}" + (" (held out)" if r["held_out"] else ""),
                f"{r['total_requests']} requests, {r['total_events']} events, {r['detections']} detections, "
                f"{r['incidents']} incidents{risk}."
                + (f" \u26a0 {r['unmatched_events']} events and {r['unmatched_actions']} actions did not match."
                   if r["unmatched_events"] or r["unmatched_actions"] else ""),
                "", "| Step | Tactic | Requests | Events | Detected | Rules |", "|---|---|---:|---:|---:|---|"]
        for s in r["steps"]:
            rules = ", ".join(f"{k}\u00d7{v}" for k, v in s["rules"].items()) or "**none (missed)**"
            out.append(f"| {s['step']} | {s['tactic']} | {s['actions']} | {s['events']} | {s['detected_events']} | {rules} |")
        out.append("")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", help="an attacks/out/<run_id> directory to correlate against the live database")
    ap.add_argument("--accumulate", help="append the per-campaign result to this JSON accumulator")
    ap.add_argument("--settle", type=float, default=20.0, help="seconds to let the event sender drain before reading")
    ap.add_argument("--emit", help="render markdown from this accumulator JSON instead of correlating")
    ap.add_argument("--baseline", default=str(ROOT / "lab" / "results" / "multiseed_baseline.json"))
    ap.add_argument("--out", help="write markdown here (default: stdout)")
    a = ap.parse_args(argv)

    if a.emit:
        acc = json.loads(Path(a.emit).read_text(encoding="utf-8"))
        md = render(acc, a.baseline)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(md, encoding="utf-8")
            print(f"[correlate] wrote {a.out} ({len(acc['runs'])} campaigns)")
        else:
            sys.stdout.write(md)
        return

    if not a.run:
        ap.error("give --run <dir> to correlate, or --emit <acc.json> to render")
    from lab.runner import _live_engine  # guarded: only the local 'bankshield' database
    engine = _live_engine()
    try:
        result = correlate(a.run, engine, a.settle)
    finally:
        engine.dispose()
    print(f"[correlate] {result['campaign']}: {result['steps_detected']}/{result['steps_total']} steps detected, "
          f"{result['detections']} detections, rules: {sorted(result['rules_fired']) or 'none'}")
    if result["unmatched_events"] or result["unmatched_actions"]:
        print(f"[correlate] WARNING unmatched: {result['unmatched_events']} events, {result['unmatched_actions']} actions")
    if a.accumulate:
        path = Path(a.accumulate)
        acc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"runs": []}
        acc["runs"] = [r for r in acc["runs"] if r["campaign"] != result["campaign"]] + [result]
        path.write_text(json.dumps(acc, indent=2) + "\n", encoding="utf-8")
        print(f"[correlate] accumulated -> {path} ({len(acc['runs'])} campaigns)")


if __name__ == "__main__":
    main()
