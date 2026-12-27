"""How often do the payload rules raise a false alarm on public, ordinary web traffic? (G18, G21)

  backend/.venv-win/Scripts/python -I eval/wcp_false_alarms.py [--workers 10]     all 1,040,242 requests

The method was written down and committed before the first run: improvement/WEB_FALSE_ALARMS.md. The rules are not changed because of the result.
Data (not in git): legitimate.zip of github.com/openappsec/waf-comparison-project, Apache-2.0, in eval/external/raw/wcp_legitimate. The requests were
recorded from real people browsing, so no request text is written to the result file; examples stay in the git-ignored data folder.
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import random
import sys
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, unquote

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "backend")]

from app.detection import normalizer  # noqa: E402
from app.detection.rules import rule_command_injection as cmdi, rule_network_recon as recon, rule_path_traversal as path, sql_injection as sqli  # noqa: E402
from app.models.telemetry import SecurityEvent  # noqa: E402
from demobank.events import build_event, too_large  # noqa: E402

RAW = ROOT / "eval" / "external" / "raw" / "wcp_legitimate"
SHA256 = "58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778"
RESULT = ROOT / "eval" / "results" / "wcp_false_alarms.json"
RULES = {"SQL_INJECTION_INDICATOR": (sqli.evaluate_sql_injection, sqli.COMPILED_PATTERNS, normalizer.sql_views),
         "COMMAND_INJECTION_EXPLOIT": (cmdi.evaluate_command_injection, cmdi.COMPILED_CMD_PATTERNS, normalizer.shell_views),
         "PATH_TRAVERSAL_INDICATOR": (path.evaluate_path_traversal, path.COMPILED_TRAVERSAL_PATTERNS, normalizer.path_views),
         "NETWORK_RECON_SCANNER": (recon.evaluate_network_recon, None, None)}
ANY = "ANY RULE"
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}
MAX_BODY, MAX_FIELDS = 8192, 100  # the same limits as the demo bank has for the rest of a request
ROUNDS, SEED = 2000, 1337


def domain(host):
    """The website a request went to: www.shop.co.il:443 -> shop.co.il. A short rule, not the full list of public suffixes."""
    parts = str(host).lower().rsplit(":", 1)[0].strip(".").split(".")
    return ".".join(parts[-3:] if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else parts[-2:])


def as_request(r):
    """A recorded request in the form in which the demo bank's web framework hands it over: path decoded once, query as sent."""
    target = r["url"].partition("#")[0]
    raw_path, _, query = target.partition("?")
    headers = {k.lower(): v for k, v in r["headers"].items()}
    scope = {"path": unquote(raw_path), "raw_path": raw_path.encode("utf-8", "replace"), "query_string": query.encode("utf-8", "replace")}
    return SimpleNamespace(method=r["method"], scope=scope, headers=headers, state=SimpleNamespace(), client=SimpleNamespace(host="198.51.100.10"))


def to_event(request):
    """Exactly what the demo bank reports about this request, answered with 200."""
    e = build_event(request, 200)
    return SecurityEvent(source=e["source"], event_type="web_request", source_ip=e["source_ip"], resource=e["resource"], metadata_json=e["metadata"])


def body_fields(r):
    """The values in a form or JSON body as {name: text}, or None if it has another form or is too large."""
    text = r["data"]
    if not text or len(text) > MAX_BODY:
        return None
    kind = next((str(v).lower() for k, v in r["headers"].items() if k.lower() == "content-type"), "")
    if "x-www-form-urlencoded" in kind:
        return {f"body.{i}": v for i, (_, v) in enumerate(parse_qsl(text, keep_blank_values=True)[:MAX_FIELDS])}
    try:
        todo, values = [json.loads(text)], []
    except (ValueError, RecursionError):
        return None
    if not isinstance(todo[0], (dict, list)):
        return None
    while todo and len(values) < MAX_FIELDS:
        item = todo.pop(0)
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, (dict, list)):
            todo += item.values() if isinstance(item, dict) else item
    return {f"body.{i}": v for i, v in enumerate(values)}


def alarms(event):
    """{rule: pattern that matched first}"""
    found = {}
    for name, (rule, patterns, views) in RULES.items():
        if rule(event, None):
            found[name] = normalizer.first_match(event, patterns, views).re.pattern if patterns else "scanner name in the user agent"
    return found


def one(names):
    """Some recordings: [(recording, domain, is it the visited site, counts)], where counts has the requests and the alarms per rule."""
    totals, patterns, examples, facts, seen = defaultdict(Counter), Counter(), [], Counter(), {}
    with zipfile.ZipFile(RAW / "legitimate.zip") as z:
        for recording in names:
            rows, visited = json.loads(z.read(recording)), None
            for r in rows:
                request = as_request(r)
                site = domain(request.headers.get("host", "unknown"))
                visited = visited or site
                hit = alarms(to_event(request))
                c = totals[recording, site, site == visited]
                c["requests"] += 1
                c.update(list(hit))
                c[ANY] += bool(hit)
                facts["larger than the bank accepts"] += too_large(request)
                seen[hashlib.blake2b(f"{site} {r['method']} {r['url']}".encode("utf-8", "replace"), digest_size=8).digest()] = tuple(sorted(hit))
                fields = body_fields(r)
                facts["with a body"] += bool(r["data"])
                if fields is not None:
                    more = alarms(SecurityEvent(source="web", event_type="web_request", source_ip="198.51.100.10", resource="/", metadata_json=fields))
                    c["bodies"] += 1
                    c.update(["body " + k for k in more])
                    c["body " + ANY] += bool(more)
                    patterns.update(("body", *x) for x in more.items())
                patterns.update(("request", *x) for x in hit.items())
                if hit:
                    examples.append({"recording": recording, "rules": hit, "url": r["url"][:2000], "user_agent": request.headers.get("user-agent", "")})
    return dict(totals), patterns, examples, facts, seen, len(names)


def interval(groups, hits, of):
    """95% bootstrap interval of the rate per 10,000: whole groups are drawn, because requests of one group resemble each other."""
    pairs, rng = [(c[hits], c[of]) for c in groups.values() if c[of]], random.Random(SEED)
    rates = []
    for _ in range(ROUNDS):
        drawn = rng.choices(pairs, k=len(pairs))
        rates.append(1e4 * sum(h for h, _ in drawn) / sum(n for _, n in drawn))
    rates.sort()
    return [round(rates[int(ROUNDS * q)], 2) for q in (0.025, 0.975)]


def grouped(totals, key, keep=lambda k: True):
    out = defaultdict(Counter)
    for k, c in totals.items():
        if keep(k):
            out[key(k)].update(c)
    return out


def table(totals, hits_prefix="", of="requests", keep=lambda k: True):
    sites, recordings = grouped(totals, lambda k: k[1], keep), grouped(totals, lambda k: k[0], keep)
    n, out = sum(c[of] for c in sites.values()), {}
    for name in (*RULES, ANY):
        key = hits_prefix + name
        hits = sum(c[key] for c in sites.values())
        out[name] = {"false_alarms": hits, "of": n, "per_10000": round(1e4 * hits / n, 2), "ci95_by_website": interval(sites, key, of), "ci95_by_recording": interval(recordings, key, of),
                     "websites_with_alarm": sum(c[key] > 0 for c in sites.values()), "websites": sum(c[of] > 0 for c in sites.values()),
                     "largest_website_share": round(max(c[key] for c in sites.values()) / hits, 3) if hits else None}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=10)
    a = ap.parse_args()
    start = time.time()
    with open(RAW / "legitimate.zip", "rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SHA256:
            raise SystemExit("legitimate.zip is not the file that the method was written for.")
    with zipfile.ZipFile(RAW / "legitimate.zip") as z:
        names = [i.filename for i in sorted(z.infolist(), key=lambda i: -i.file_size)]
    totals, patterns, examples, facts, seen, done = {}, Counter(), [], Counter(), {}, 0
    with ProcessPoolExecutor(a.workers, mp_context=mp.get_context("spawn")) as pool:
        for job in as_completed([pool.submit(one, names[i::80]) for i in range(80)]):
            t, p, e, f, s, n = job.result()
            totals |= t; patterns += p; examples += e; facts += f; seen |= s; done += n
            print(f"{done} of {len(names)} recordings, {time.time() - start:.0f} s", file=sys.stderr, flush=True)
    out = {"main": table(totals), "visited_site_only": table(totals, keep=lambda k: k[2]), "bodies": table(totals, "body ", "bodies"),
           "different_requests": {"requests": len(seen), **{n: sum(n in h for h in seen.values()) for n in RULES}, ANY: sum(map(bool, seen.values()))},
           "patterns": [{"part": part, "rule": rule, "pattern": pattern, "alarms": n} for (part, rule, pattern), n in patterns.most_common()],
           "facts": dict(facts), "recordings": len(names),
           "meta": {"data": "openappsec/waf-comparison-project, legitimate.zip", "sha256": SHA256, "bootstrap": {"rounds": ROUNDS, "seed": SEED}, "seconds": round(time.time() - start),
                    "note": "All requests, no sample. Ordinary according to the publisher, not checked by us. Method: improvement/WEB_FALSE_ALARMS.md."}}
    RESULT.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    (RAW / "examples.json").write_text(json.dumps(examples), encoding="utf-8")
    for title in ("main", "visited_site_only", "bodies"):
        print(f"\n{title}\n| Rule | False alarms | of | per 10,000 | 95%, by website | 95%, by recording | Websites with an alarm |\n|---|" + "---:|" * 6)
        for name, r in out[title].items():
            print(f"| {name} | {r['false_alarms']:,} | {r['of']:,} | {r['per_10000']} | {r['ci95_by_website']} | {r['ci95_by_recording']} | {r['websites_with_alarm']} of {r['websites']} |")
    print("\n", out["different_requests"], out["facts"], out["meta"]["seconds"], "s")


if __name__ == "__main__":
    main()
