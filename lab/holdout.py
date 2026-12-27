"""Held-out campaigns (P2.12). Do not tune rules, windows, weights or thresholds on them.

They run only with an explicit flag, always as their own stream: mixing them into the development stream would
change the random draws (IPs, victims, timing) of every other campaign.
"""
import hashlib
import json

from lab.actors import SCENARIO_DIR, all_scenario_ids, load_scenario

HELD_OUT = ("C2", "C4")
# Development campaigns added after the baseline. Tuning on them is allowed, but each runs as its own stream so that the
# original development stream, and every number measured on it, stays comparable.
SEPARATE = ("C7",)
HASH_FILE = SCENARIO_DIR / "HELD_OUT.json"
# Attacks for the comparison of the two versions of the correlation rules (P8.7), written before version 2 was designed.
V2_DIR = SCENARIO_DIR.parent / "held_out_v2"


def development_ids():
    return [c for c in all_scenario_ids() if c not in HELD_OUT + SEPARATE]


def current_hashes():
    """SHA-256 of each held-out scenario, with newlines normalised so Windows and Linux checkouts agree."""
    return _hashes(next(SCENARIO_DIR.glob(f"{cid}_*.yaml")) for cid in HELD_OUT)


def _hashes(paths):
    return {p.name: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in paths}


def v2_hashes():
    return _hashes(sorted(V2_DIR.glob("*.yaml")))


def v2_attacks():
    if json.loads((V2_DIR / "HELD_OUT.json").read_text(encoding="utf-8"))["sha256"] != v2_hashes():
        raise RuntimeError("A held-out scenario changed since it was frozen (see lab/held_out_v2/HELD_OUT.json).")
    return [load_scenario(p) for p in sorted(V2_DIR.glob("*.yaml"))]


def verify_frozen():
    if json.loads(HASH_FILE.read_text(encoding="utf-8"))["sha256"] != current_hashes():
        raise RuntimeError("A held-out scenario changed since it was frozen (see lab/scenarios/HELD_OUT.json).")


def resolve(requested, include_held_out=False):
    """CLI campaign list -> ids. 'all' means the development set; held-out ids need the flag and run alone."""
    if requested == ["all"]:
        return development_ids()
    held = [c for c in requested if c in HELD_OUT]
    if held and not include_held_out:
        raise ValueError(f"{', '.join(held)} held out from tuning. Pass --include-held-out only for a baseline or final run.")
    if held and len(held) != len(requested):
        raise ValueError("Run held-out campaigns on their own, not mixed with development campaigns.")
    if held:
        verify_frozen()
    return list(requested)
