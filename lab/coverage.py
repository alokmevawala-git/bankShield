"""Which stage of which campaign did the existing rules detect? (P2.10)"""
from collections import Counter, defaultdict


def coverage(events, labels, detections):
    by_event = defaultdict(list)
    for d in detections:
        by_event[d["lab_id"]].append(d)
    steps = defaultdict(lambda: {"events": 0, "detected_events": 0, "rules": Counter()})
    benign = {"events": 0, "flagged_events": 0, "rules": Counter(), "hard_negative_flagged": 0, "hard_negative_total": 0}
    for e in events:
        lab = labels[e["lab_id"]]
        ds = by_event.get(e["lab_id"], [])
        if lab["attack"]:
            s = steps[(lab["campaign_id"], lab["step_id"], lab["tactic"])]
            s["events"] += 1
            if ds:
                s["detected_events"] += 1
                s["rules"].update(d["rule_name"] for d in ds)
        else:
            benign["events"] += 1
            if lab["kind"] == "hard-negative":
                benign["hard_negative_total"] += 1
            if ds:
                benign["flagged_events"] += 1
                benign["rules"].update(d["rule_name"] for d in ds)
                if lab["kind"] == "hard-negative":
                    benign["hard_negative_flagged"] += 1
    rows = [{"campaign": c, "step": st, "tactic": tac, "events": v["events"], "detected_events": v["detected_events"],
             "rules": dict(v["rules"])} for (c, st, tac), v in sorted(steps.items())]
    return {"steps": rows, "benign": {**benign, "rules": dict(benign["rules"])}}


def to_markdown(cov, speed):
    out = [f"### Detection coverage by campaign step (speed: {speed})", "",
           "| Campaign | Step | Tactic | Events | Detected | Rules that fired |", "|---|---|---|---:|---:|---|"]
    for r in cov["steps"]:
        rules = ", ".join(f"{k} x{v}" for k, v in r["rules"].items()) or "**none (missed)**"
        out.append(f"| {r['campaign']} | {r['step']} | {r['tactic']} | {r['events']} | {r['detected_events']} | {rules} |")
    b = cov["benign"]
    out += ["", f"Benign events: {b['events']}, flagged: {b['flagged_events']} "
                f"({b['flagged_events'] / max(b['events'], 1):.1%}); hard negatives flagged: "
                f"{b['hard_negative_flagged']}/{b['hard_negative_total']}. Rules on benign: {b['rules'] or 'none'}"]
    return "\n".join(out) + "\n"
