"""Attacker campaign compiler and benign-user generator. Pure functions of (scenario, seed, clock)."""
import ipaddress
import json
import math
import random
import re
from datetime import timedelta
from pathlib import Path

import yaml

from lab.clock import SimClock

ROOT = Path(__file__).resolve().parent.parent
SCENARIO_DIR = Path(__file__).resolve().parent / "scenarios"
EVAL_TRAIN = ROOT / "eval" / "data" / "splits" / "train.jsonl"

# Documentation ranges only (RFC 5737). Benign users live in 192.0.2.10-200. Attackers use the other two.
BENIGN_NET = ipaddress.ip_network("192.0.2.0/24")
BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "MyBank-Mobile/3.2 (Android 14)",
]
# Relative weight of an event starting in each hour of the day (benign daily pattern).
HOUR_WEIGHT = [1, 1, 1, 1, 1, 2, 4, 8, 12, 14, 14, 13, 11, 12, 13, 13, 12, 10, 8, 6, 4, 3, 2, 1]


def load_scenario(path_or_id):
    """A path, an id in lab/scenarios, or a finished scenario (lab/adaptive.py builds its own)."""
    if isinstance(path_or_id, dict):
        return path_or_id
    p = Path(path_or_id)
    if not p.exists():
        matches = sorted(SCENARIO_DIR.glob(f"{path_or_id}_*.yaml")) or sorted(SCENARIO_DIR.glob(f"{path_or_id}.yaml"))
        if not matches:
            raise FileNotFoundError(f"no scenario {path_or_id!r} in {SCENARIO_DIR}")
        p = matches[0]
    scn = yaml.safe_load(p.read_text(encoding="utf-8"))
    for key in ("id", "name", "steps"):
        if key not in scn:
            raise ValueError(f"{p.name}: missing '{key}'")
    for st in scn["steps"]:
        for key in ("id", "tactic", "technique", "at", "count", "event"):
            if key not in st:
                raise ValueError(f"{p.name}: step {st.get('id')!r} missing '{key}'")
    return scn


def all_scenario_ids():
    return [p.name.split("_")[0] for p in sorted(SCENARIO_DIR.glob("*.yaml"))]


# ---------------------------------------------------------------- roster
def make_roster(rng, n=60):
    hosts = rng.sample(range(10, 201), n)
    return [{"username": f"cust{i + 1:03d}", "home_ip": str(BENIGN_NET.network_address + h),
             "account": f"ACC-{100000 + i:06d}"} for i, h in enumerate(hosts)]


def _resolve(value, rng, ctx):
    """Resolve value specs: {uniform:[a,b]}, {choice:[...]}, '{template}' strings, nested dicts and lists."""
    if isinstance(value, dict):
        if set(value) == {"uniform"}:
            a, b = value["uniform"]
            return round(rng.uniform(a, b), 2)
        if set(value) == {"choice"}:
            return rng.choice(value["choice"])
        return {k: _resolve(v, rng, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v, rng, ctx) for v in value]
    if isinstance(value, str) and "{" in value:
        return re.sub(r"\{(\w+)\}", lambda m: str(ctx.get(m.group(1), m.group(0))), value)
    return value


class IpAllocator:
    """Hands out unique attacker IPs so two campaigns never share an address by accident."""

    def __init__(self, rng):
        self.rng, self.used = rng, set()

    def take(self, net, n):
        net = ipaddress.ip_network(net)
        hosts = [h for h in net.hosts() if str(h) not in self.used]
        picked = self.rng.sample(hosts, n)
        self.used.update(str(h) for h in picked)
        return [str(h) for h in picked]


def compile_campaign(scn, instance, clock, rng, roster, ips, start_offset_s=0.0):
    """Expand one campaign instance into events + labels. Returns (events, labels, span_seconds)."""
    actor = scn.get("actor", {})
    attacker_ips = ips.take(actor.get("ip_net", "198.51.100.0/24"), actor.get("ip_count", 1))
    victim = rng.choice(roster)
    targets = rng.sample(roster, scn.get("targets", {}).get("count", 1)) if "targets" in scn else [victim]
    insider = scn.get("insider", {}).get("username")
    by_user = {r["username"]: r for r in roster}
    events, labels = [], []
    span = 0.0
    for st in scn["steps"]:
        every = st.get("every", {"value": 1, "jitter": 0})
        gap = clock.dilate(_dur(every["value"]))
        t = start_offset_s + clock.dilate(_dur(st["at"]))
        ev = st["event"]
        probes, payloads = ev.get("probes"), ev.get("payloads")
        for i in range(st["count"]):
            if i:
                t += gap * (1 + rng.uniform(-every.get("jitter", 0), every.get("jitter", 0)))
            ukind = st.get("username")
            uname = {"victim": victim["username"], "insider": insider, "target": targets[i % len(targets)]["username"], None: None}.get(ukind, ukind)
            ukind_ip = st.get("source_ip", "attacker")
            ip = {"attacker": attacker_ips[0], "pool": attacker_ips[rng.randrange(len(attacker_ips))],
                  "victim_home": victim["home_ip"]}.get(ukind_ip, ukind_ip)
            ctx = {"victim": victim["username"], "victim_account": victim["account"], "i": i,
                   "user_account": by_user[uname]["account"] if uname in by_user else "ACC-UNKNOWN",
                   "probe": probes[i % len(probes)] if probes else ""}
            meta = _resolve(ev.get("metadata", {}), rng, ctx)
            resource = _resolve(ev["resource"], rng, ctx)
            if payloads:
                payload = payloads[i % len(payloads)]
                if ev.get("payload_field", "param") == "resource":
                    resource = f"{resource}?q={payload}"
                else:
                    meta["param"] = payload
            events.append({"timestamp": clock.start + timedelta(seconds=t), "source": ev["source"],
                           "event_type": ev["event_type"], "username": uname, "source_ip": ip,
                           "resource": resource, "severity": ev.get("severity", "info"), "metadata": meta})
            if "benign_kind" in st:  # an ordinary look-alike placed in the scenario to test for false alerts
                labels.append({"attack": False, "kind": st["benign_kind"]})
            else:
                labels.append({"attack": True, "campaign_id": scn["id"], "instance": instance, "step_id": st["id"],
                               "tactic": st["tactic"], "technique": st["technique"]})
            span = max(span, t - start_offset_s)
    return events, labels, span


def _dur(v):
    from lab.clock import parse_duration
    return parse_duration(v)


# ---------------------------------------------------------------- benign
def _hard_negatives():
    if not EVAL_TRAIN.exists():
        return []
    rows = [json.loads(line) for line in EVAL_TRAIN.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r for r in rows if r["label"] == "benign"]  # train split only: no test leakage into the lab


def generate_benign(n, roster, clock, rng, horizon_s, hard_negative_rate=0.10):
    """n benign events with daily patterns, typos, normal-sized transfers and a share of hard-negative text."""
    hn = _hard_negatives()
    events, labels = [], []
    last_transfer = {}
    analysts = ["analyst"]

    def pick_time():
        while True:
            t = rng.uniform(0, horizon_s)
            hour = (clock.start + timedelta(seconds=t)).hour
            if rng.random() < HOUR_WEIGHT[hour] / 14:
                return t

    def add(t, user, ip, event_type, resource, severity="info", meta=None, kind="benign"):
        events.append({"timestamp": clock.start + timedelta(seconds=t), "source": "web", "event_type": event_type,
                       "username": user, "source_ip": ip, "resource": resource, "severity": severity,
                       "metadata": meta or {}})
        labels.append({"attack": False, "kind": kind})

    while len(events) < n:
        u = rng.choice(roster)
        t = pick_time()
        r = rng.random()
        ua = {"user_agent": rng.choice(BROWSER_UAS)}
        if r < hard_negative_rate and hn:
            s = rng.choice(hn)
            if s["field"] == "resource":
                add(t, u["username"], u["home_ip"], "web_request", s["text"], meta=ua, kind="hard-negative")
            elif s["field"] == "param":
                add(t, u["username"], u["home_ip"], "web_request", "/api/v1/search", meta={**ua, "param": s["text"]}, kind="hard-negative")
            else:
                add(t, u["username"], u["home_ip"], "web_request", "/api/v1/accounts", meta={"user_agent": s["text"]}, kind="hard-negative")
        elif r < 0.25:
            add(t, u["username"], u["home_ip"], "login_success", "/api/v1/auth/login", meta=ua)
        elif r < 0.30:  # mistyped password, then success a little later
            add(t, u["username"], u["home_ip"], "login_failed", "/api/v1/auth/login", "low", ua, kind="typo")
            add(t + rng.uniform(8, 40), u["username"], u["home_ip"], "login_success", "/api/v1/auth/login", meta=ua)
        elif r < 0.40:
            if t - last_transfer.get(u["username"], -1e9) < 900:
                continue
            last_transfer[u["username"]] = t
            amt = min(9000.0, round(math.exp(rng.gauss(6.0, 1.0)), 2))
            add(t, u["username"], u["home_ip"], "funds_transferred", "/api/v1/banking/transfer", "info",
                {"amount": amt, "source_account": u["account"], "destination_account": f"ACC-{rng.randrange(200000, 299999)}"})
        elif r < 0.43:
            add(t, rng.choice(analysts), "192.0.2.201", "data_access", f"/api/v1/audit/customers/{rng.randrange(1, 500)}",
                meta={"records": rng.randrange(1, 20)}, kind="analyst-work")
        else:
            add(t, u["username"], u["home_ip"], "web_request",
                rng.choice(["/api/v1/accounts", f"/api/v1/accounts/{u['account']}/balance", "/api/v1/statements", "/api/v1/profile"]), meta=ua)
    return events[: n + 1], labels[: n + 1]
