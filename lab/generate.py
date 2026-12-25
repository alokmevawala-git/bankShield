"""Compose campaigns + benign noise into one strictly time-ordered, labeled event stream."""
import random

from lab.actors import IpAllocator, all_scenario_ids, compile_campaign, generate_benign, load_scenario, make_roster
from lab.clock import DEFAULT_START, SimClock


def build_stream(campaigns, speed="fast", seed=1, noise_ratio=5.0, instances=1, start=DEFAULT_START, hard_negative_rate=0.10):
    """Returns (events, labels). Same arguments -> byte-identical output."""
    rng = random.Random(seed)
    clock = SimClock(start, speed)
    roster = make_roster(rng)
    ips = IpAllocator(rng)
    events, labels, horizon = [], [], 0.0
    for cid in campaigns:
        scn = load_scenario(cid)
        for inst in range(instances):
            offset = clock.dilate(rng.uniform(0, 3600)) + inst * clock.dilate(1800)
            ev, lb, span = compile_campaign(scn, inst, clock, rng, roster, ips, start_offset_s=offset)
            events += ev
            labels += lb
            horizon = max(horizon, offset + span)
    n_attack = len(events)
    horizon = max(horizon + clock.dilate(600), 3600.0)
    if noise_ratio > 0:
        bev, blb = generate_benign(int(round(n_attack * noise_ratio)), roster, clock, rng, horizon, hard_negative_rate)
        events += bev
        labels += blb
    order = sorted(range(len(events)), key=lambda i: (events[i]["timestamp"], i))  # stable, strict time order
    out_events, out_labels = [], {}
    for n, i in enumerate(order, 1):
        lab_id = f"E{n:06d}"
        e = dict(events[i])
        e["lab_id"] = lab_id
        e["metadata"] = {**e["metadata"], "lab_id": lab_id}  # opaque id only; the label itself never leaves labels.json
        out_events.append(e)
        out_labels[lab_id] = labels[i]
    return out_events, out_labels


__all__ = ["build_stream", "all_scenario_ids"]
