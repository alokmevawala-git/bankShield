"""P8.5: how many events per second can BankShield take, how long does one event wait, and what does the block check cost?

  python scripts/load_test.py run                  about 20 minutes; writes lab/results/p8_load.md and .json
  python scripts/load_test.py run --events 100 --repeats 1 --growth 300 --out <folder>    a quick try

Makes a PostgreSQL server of its own in a temporary folder and deletes it afterwards, so your data is never touched.
Needs initdb and pg_ctl (--pg-bin, or on the PATH). Sender, BankShield and PostgreSQL share one computer.
"""
import argparse
import http.client
import json
import os
import platform
import random
import secrets
import shutil
import socket
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from collections import defaultdict
from datetime import timedelta
from math import ceil
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
WINDOWS_PG = Path("C:/Program Files/PostgreSQL/16/bin")
SENDERS = (1, 4, 16)
LONG_LIST = 10_000
# name -> (block check installed, addresses on the list)
CHECKS = {"on, empty list": (True, 0), f"on, {LONG_LIST:,} addresses": (True, LONG_LIST), "off": (False, 0)}
MIXED, ORDINARY = "lab mix", "ordinary only"
BLOCKED = "10.200.0.1"  # first address of the long list


def percentile(values, share):
    """Nearest rank: the smallest value that at least this share of the values does not exceed."""
    ordered = sorted(values)
    return ordered[max(0, ceil(share * len(ordered)) - 1)]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def workload(kind, n):
    """n events in time order: development campaigns and ordinary traffic of the lab, day after day, as JSON bodies."""
    from lab import holdout
    from lab.clock import DEFAULT_START
    from lab.generate import build_stream
    out, seed, start = [], 101, DEFAULT_START
    while len(out) < n:
        events, labels = build_stream(holdout.development_ids(), "normal", seed, start=start)
        out += [e for e in events if kind == MIXED or not labels[e["lab_id"]]["attack"]]
        start, seed = max(events[-1]["timestamp"], start) + timedelta(hours=1), seed + 1
    keys = ("source", "event_type", "username", "source_ip", "resource", "severity", "metadata")
    return [json.dumps({**{k: e[k] for k in keys}, "timestamp": e["timestamp"].isoformat()}).encode() for e in out[:n]]


# ---------------------------------------------------------------- the two servers
class Postgres:
    def __init__(self, folder, binaries):
        self.folder, self.port = Path(folder) / "pg", free_port()
        self.audit_key, self.seeded = secrets.token_hex(32), None  # the first server fills a database; the others start from copies of it
        exe = ".exe" if os.name == "nt" else ""
        self.tool = {t: str(Path(binaries) / (t + exe)) if binaries else shutil.which(t) for t in ("initdb", "pg_ctl")}
        if not all(self.tool.values()):
            raise SystemExit("initdb and pg_ctl were not found. Give their folder with --pg-bin.")

    def __enter__(self):
        # No password: the server listens on 127.0.0.1 only, holds invented data and is deleted at the end
        subprocess.run([self.tool["initdb"], "-D", str(self.folder), "-U", "load", "-A", "trust", "-E", "UTF8", "--locale=C"], check=True, stdout=subprocess.DEVNULL)  # nosec B603
        with (self.folder / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(f"\nport = {self.port}\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\n")
        subprocess.run([self.tool["pg_ctl"], "-D", str(self.folder), "-l", str(self.folder / "log.txt"), "-w", "start"], check=True, stdout=subprocess.DEVNULL)  # nosec B603
        return self

    def __exit__(self, *_):
        subprocess.run([self.tool["pg_ctl"], "-D", str(self.folder), "-m", "fast", "-w", "stop"], check=False, stdout=subprocess.DEVNULL)  # nosec B603

    def sql(self, statement, database="postgres", rows=None):
        import psycopg2
        connection = psycopg2.connect(host="127.0.0.1", port=self.port, user="load", dbname=database)
        connection.autocommit = True
        try:
            with connection.cursor() as c:
                if rows is not None:
                    c.executemany(statement, rows)
                    return None
                c.execute(statement)
                return c.fetchall() if c.description else None
        finally:
            connection.close()


class Server:
    """BankShield on a new database. It runs in an empty folder, so it cannot read backend/.env or its database settings."""

    def __init__(self, pg, folder, name, check=True, listed=0):
        self.pg, self.folder, self.name, self.check, self.listed = pg, Path(folder) / name, name, check, listed
        self.port, self.token = free_port(), secrets.token_urlsafe(32)
        self.env = {**os.environ, "PYTHONPATH": str(ROOT / "backend"), "POSTGRES_SERVER": "127.0.0.1", "POSTGRES_PORT": str(pg.port), "POSTGRES_USER": "load",
                    "POSTGRES_PASSWORD": "", "POSTGRES_DB": name, "SECRET_KEY": secrets.token_hex(32), "INGEST_TOKEN": self.token, "AUDIT_SIGNING_KEY": pg.audit_key,
                    "AUDIT_DIGEST_FILE": str(self.folder / "digests.jsonl"), "AUDIT_CHECK_MINUTES": "0", "INGEST_RATE_PER_SECOND": "0"}

    def __enter__(self):
        self.folder.mkdir()
        if self.pg.seeded is None:
            self.pg.sql('CREATE DATABASE "seeded"')
            env = {**self.env, "POSTGRES_DB": "seeded"}
            subprocess.run([sys.executable, str(ROOT / "backend/seed.py")], cwd=self.folder, env=env, check=True, stdout=subprocess.DEVNULL)  # nosec B603
            digests = self.folder / "digests.jsonl"
            self.pg.seeded = digests.read_bytes() if digests.exists() else b""
        self.pg.sql(f'CREATE DATABASE "{self.name}" TEMPLATE "seeded"')
        (self.folder / "digests.jsonl").write_bytes(self.pg.seeded)  # the signatures that belong to the copied audit rows
        if self.listed:
            first = [(f"10.{200 + i // 65025}.{i // 255 % 255}.{i % 255 + 1}",) for i in range(self.listed)]
            self.pg.sql("INSERT INTO blocked_ips (ip_address, reason, quarantined_by, is_active) VALUES (%s, 'load test', 'load test', true)", self.name, first)
        self.log = (self.folder / "server.txt").open("w", encoding="utf-8")
        self.process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "serve", "--port", str(self.port)] + ([] if self.check else ["--no-block-check"]),  # nosec B603
                                        cwd=self.folder, env=self.env, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.process.poll() is not None:
                raise RuntimeError(f"The server did not start:\n{(self.folder / 'server.txt').read_text(encoding='utf-8')[-2000:]}")
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    return self
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("The server did not answer")

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait(20)
        self.log.close()

    def audit(self):
        done = subprocess.run([sys.executable, str(ROOT / "scripts/audit_log.py"), "verify"], env=self.env, capture_output=True, text=True, encoding="utf-8")  # nosec B603
        return done.returncode == 0


def serve(port, block_check):
    """The real application. Without the check, its middleware is taken out before the first request."""
    import uvicorn
    from app.core.middleware import IPSFirewallMiddleware
    from app.main import app
    if not block_check:
        app.user_middleware = [m for m in app.user_middleware if m.cls is not IPSFirewallMiddleware]
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)


# ---------------------------------------------------------------- measuring
def send(port, senders, requests, expected):
    """Every sender takes the next request as soon as its last one is answered. Returns (seconds, [(end, latency in ms)])."""
    todo, lock, out, errors = iter(requests), threading.Lock(), [], []

    def work():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        try:
            c.connect()
            c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while True:
                with lock:
                    request = next(todo, None)
                if request is None or errors:
                    return
                begin = time.perf_counter()
                c.request(*request)
                answer = c.getresponse()
                body = answer.read()
                end = time.perf_counter()
                if answer.status != expected or b'"incomplete"' in body:
                    errors.append((answer.status, body[:300]))
                    return
                out.append((end, 1000 * (end - begin)))
        except Exception as e:
            errors.append(repr(e))
        finally:
            c.close()
    threads = [threading.Thread(target=work) for _ in range(senders)]
    begin = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors or len(out) != len(requests):
        raise RuntimeError(f"{len(out)} of {len(requests)} requests worked. First error: {errors[:1]}")
    return time.perf_counter() - begin, [(end - begin, ms) for end, ms in out]


def summary(seconds, samples):
    ms = [m for _, m in samples]
    return {"requests": len(ms), "seconds": seconds, "per_second": len(ms) / seconds, "p50": percentile(ms, 0.5), "p95": percentile(ms, 0.95), "p99": percentile(ms, 0.99), "max": max(ms)}


def ingest(token, bodies):
    head = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    return [("POST", "/api/v1/events", b, head) for b in bodies]


def measure(a, folder):
    bodies = {k: workload(k, a.events) for k in (MIXED, ORDINARY)}
    cells = [(MIXED, c, n) for c in CHECKS for n in SENDERS] + [(ORDINARY, "on, empty list", n) for n in SENDERS]
    rows, light, number = [], [], 0
    with Postgres(folder, a.pg_bin) as pg:
        for repeat in range(a.repeats):
            random.Random(repeat).shuffle(cells)  # so that a slow phase of the computer does not hit one setting only
            for kind, check, senders in cells:
                number += 1
                with Server(pg, folder, f"load{number}", *CHECKS[check]) as s:
                    send(s.port, senders, ingest(s.token, bodies[ORDINARY][:50]), 201)  # warm up
                    row = summary(*send(s.port, senders, ingest(s.token, bodies[kind]), 201))
                    row["alerts"] = pg.sql("SELECT count(*) FROM detections", s.name)[0][0]
                    row["audit_rows"] = pg.sql("SELECT count(*) FROM audit_logs", s.name)[0][0]
                rows.append({"kind": kind, "check": check, "senders": senders, "repeat": repeat, **row})
                print(f"{number}/{len(cells) * a.repeats} {kind}, check {check}, {senders} senders: {row['per_second']:.0f}/s, p95 {row['p95']:.0f} ms", flush=True)
            for check in CHECKS:  # a request without a login does almost nothing, so the check itself shows
                number += 1
                with Server(pg, folder, f"load{number}", *CHECKS[check]) as s:
                    for name, address, expected in (("no login (401)", "10.250.0.1", 401), ("blocked address (403)", BLOCKED, 403)):
                        if expected == 403 and not CHECKS[check][1]:
                            continue
                        request = ("GET", "/api/v1/events", None, {"X-Forwarded-For": address})
                        send(s.port, 1, [request] * 100, expected)
                        light.append({"request": name, "check": check, "repeat": repeat, **summary(*send(s.port, 1, [request] * a.light, expected))})
        with Server(pg, folder, "growth", True, 0) as s:
            seconds, samples = send(s.port, 4, ingest(s.token, workload(MIXED, a.growth)), 201)
            samples.sort()
            size = max(1, len(samples) // 6)
            blocks, begin = [], 0.0
            for i in range(0, size * 6, size):
                part = samples[i:i + size]
                blocks.append({"stored_before": i, "per_second": len(part) / (part[-1][0] - begin), "p95": percentile([m for _, m in part], 0.95)})
                begin = part[-1][0]
            intact = s.audit()
    return {"rows": rows, "light": light, "growth": blocks, "audit_intact_after_growth": intact}


def report(data):
    m = data["machine"]
    out = ["# Load test (P8.5)", "",
           f"{data['date']}, {m['system']}, {m['processors']} logical processors ({m['processor']}), Python {m['python']}, PostgreSQL with its default settings, one BankShield process.", "",
           "- Sender, BankShield and PostgreSQL ran on this one computer and share its processors. A separate database server or a slower disk gives other numbers.",
           "- Each event is stored, checked by all rules, grouped, scored and answered before the sender gets its reply. The audit log is chained and signed. The limit of events per second was switched off.",
           f"- *Lab mix*: development campaigns with ordinary traffic, about one attack event in six. That is far more alerts than a bank would have, so it is a hard case. {data['events']:,} events per run, on a new database.",
           "- With several senders, events can arrive slightly out of order. This test is about speed and does not measure detection.",
           f"- Median of {data['repeats']} runs, and the lowest and highest run for the throughput. Latency is what a sender waits.", "",
           "## Sending events", "", "| Traffic | Block check | Senders | Events per second | Median ms | p95 ms | p99 ms | Alerts per run |", "|---|---|---:|---|---:|---:|---:|---:|"]
    groups = defaultdict(list)
    for r in data["rows"]:
        groups[r["kind"], r["check"], r["senders"]].append(r)
    mid = lambda rs, k: median(r[k] for r in rs)
    for (kind, check, n), rs in sorted(groups.items(), key=lambda g: (g[0][0], list(CHECKS).index(g[0][1]), g[0][2])):
        v = [r["per_second"] for r in rs]
        out.append(f"| {kind} | {check} | {n} | {median(v):.0f} ({min(v):.0f} to {max(v):.0f}) | {mid(rs, 'p50'):.1f} | {mid(rs, 'p95'):.1f} | {mid(rs, 'p99'):.1f} | {mid(rs, 'alerts'):.0f} |")
    out += ["", "## Cost of the block check", "", "A request without a login does almost nothing else, so the difference between the rows is the check. One sender.", "",
            "| Request | Block check | Requests per second | Median ms | p95 ms |", "|---|---|---:|---:|---:|"]
    groups = defaultdict(list)
    for r in data["light"]:
        groups[r["request"], r["check"]].append(r)
    for (name, check), rs in groups.items():
        out.append(f"| {name} | {check} | {mid(rs, 'per_second'):.0f} | {mid(rs, 'p50'):.2f} | {mid(rs, 'p95'):.2f} |")
    out += ["", "## Does it get slower as the database fills?", "", "One run, 4 senders, lab mix, block check on.", "", "| Events already stored | Events per second | p95 ms |", "|---:|---:|---:|"]
    out += [f"| {b['stored_before']:,} | {b['per_second']:.0f} | {b['p95']:.1f} |" for b in data["growth"]]
    out += ["", f"The audit log was checked after this run: {'intact' if data['audit_intact_after_growth'] else '**NOT INTACT**'}."]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["run", "serve"])
    ap.add_argument("--events", type=int, default=1500)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--growth", type=int, default=12000)
    ap.add_argument("--light", type=int, default=2000)
    ap.add_argument("--pg-bin", default=str(WINDOWS_PG) if WINDOWS_PG.exists() else None)
    ap.add_argument("--out", default=str(ROOT / "lab/results"))
    ap.add_argument("--port", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--no-block-check", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.command == "serve":
        return serve(a.port, not a.no_block_check)
    from lab.labels import git_sha
    folder = tempfile.mkdtemp(prefix="bankshield-load-")
    try:
        data = measure(a, folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    data = {"date": time.strftime("%Y-%m-%d"), "git_sha": git_sha(), "events": a.events, "repeats": a.repeats,
            "machine": {"system": f"{platform.system()} {platform.release()}", "processors": os.cpu_count(), "processor": platform.processor(), "python": platform.python_version()}, **data}
    out = Path(a.out)
    lines = report(data)
    (out / "p8_load.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "p8_load.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
