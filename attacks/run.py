"""Run live attacks against the demo bank and write ground-truth labels.

  python -m attacks.run --campaigns all
  python -m attacks.run --campaigns C1 C3 --target http://127.0.0.1:8100

Output goes to attacks/out/<run_id>/: labels.jsonl (one row per attacker request), summary.json, manifest.json.
Only a loopback or private demo bank is a valid target (checked against /health before anything is sent).
"""
import argparse
import json
import platform
import random
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from attacks.campaigns import CAMPAIGNS, HELD_OUT
from attacks.client import AttackClient, usable_source_ips

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent / "out"
LOOPBACK_POOL = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"]


def _git_sha():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def choose_source_ips(target, requested=None):
    """A loopback target can use several loopback source addresses; a remote (VM) target uses the OS default route."""
    if requested:
        return requested
    host = urlsplit(target).hostname or ""
    if host in ("127.0.0.1", "localhost"):
        return usable_source_ips(LOOPBACK_POOL) or ["127.0.0.1"]
    return [None]


def run(target, campaigns, source_ips=None, seed=1, client=None, out_root=OUT):
    """Returns the output directory. Pass `client` (an AttackClient) only in tests; otherwise one is built."""
    rng = random.Random(seed)
    own = client is None
    if own:
        client = AttackClient(target, choose_source_ips(target, source_ips))
    try:
        health = client.preflight()  # raises UnsafeTarget unless this really is the demo bank
        for cid in campaigns:
            CAMPAIGNS[cid](client, rng)
        actions = client.actions
    finally:
        if own:
            client.close()

    run_id = f"{'-'.join(campaigns) if len(campaigns) < 4 else 'set'}_{datetime.now(timezone.utc):%Y%m%d-%H%M%S}"
    out_dir = out_root / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "labels.jsonl").write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in actions), encoding="utf-8")
    per_step = Counter((a["campaign"], a["step"]) for a in actions)
    summary = {"campaigns": campaigns, "held_out_included": sorted(set(campaigns) & set(HELD_OUT)),
               "target": target, "hardened": health.get("hardened"), "source_ips": client.source_ips,
               "total_requests": len(actions),
               "by_status": dict(Counter(a["status"] for a in actions)),
               "by_step": {f"{c}/{s}": n for (c, s), n in sorted(per_step.items())}}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out_dir / "manifest.json").write_text(json.dumps(
        {"git_sha": _git_sha(), "python": platform.python_version(), "seed": seed,
         "created": datetime.now(timezone.utc).isoformat(), **summary}, indent=2) + "\n", encoding="utf-8")
    return out_dir, summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="http://127.0.0.1:8100", help="demo bank base URL (loopback or private only)")
    ap.add_argument("--campaigns", nargs="+", default=["all"], help="ids like C1 C3, or 'all'")
    ap.add_argument("--source-ips", nargs="+", default=None, help="override source addresses (default: auto)")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args(argv)
    campaigns = list(CAMPAIGNS) if a.campaigns == ["all"] else a.campaigns
    unknown = [c for c in campaigns if c not in CAMPAIGNS]
    if unknown:
        ap.error(f"unknown campaigns: {unknown}. Choose from {list(CAMPAIGNS)} or 'all'.")
    out_dir, summary = run(a.target, campaigns, a.source_ips, a.seed)
    print(f"[attacks] {summary['total_requests']} requests -> {out_dir}")
    print(f"[attacks] by status: {summary['by_status']}")
    if summary["held_out_included"]:
        print(f"[attacks] NOTE: held-out campaigns included ({', '.join(summary['held_out_included'])}). "
              f"Do not tune detection on these results.")


if __name__ == "__main__":
    main()
