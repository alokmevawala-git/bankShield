"""Turn the downloaded public files (eval/external/raw/) into labeled samples: eval/data/public_samples.jsonl.

Rules are deliberately independent of the detection rules: nothing here looks at what BankShield detects,
so the public part cannot be tuned to the rules. Filters only remove things that are not attacks on their own.

Label = the category of the source file (a SecLists SQLi file gives 'sqli'). This is a source-asserted label,
not a hand-verified one (state this as a threat to validity). CRS samples are only taken from tests that
expect the rule to fire (expect_ids), and only from the request URI or body.

Samples are text only. They are fed to detection rules as strings and never executed.

Run:  backend\\.venv-win\\Scripts\\python -m eval.build_public   (needs eval/fetch_public.py to have run)
"""
import json
import random
import re
from pathlib import Path

import yaml

HERE = Path(__file__).parent
RAW = HERE / "external" / "raw"
OUT = HERE / "data" / "public_samples.jsonl"
SEED = 1337

CAP_TXT = 20        # per text file
CAP_COMMIX = 40     # commix is 8k templated lines
CAP_CRS = 2         # per CRS rule file
MIN_LEN = 6         # bare words and single characters are not attacks by themselves
MIN_SYMBOLS = 2     # needs at least two non-alphanumeric, non-space characters
MAX_LEN = 500

TXT_SOURCES = {  # (source name, relative path) -> category
    ("seclists", "Fuzzing/Databases/SQLi/"): "sqli",
    ("seclists", "Fuzzing/LFI/"): "path",
    ("seclists", "Fuzzing/command-injection-commix.txt"): "cmdi",
    ("payloadsallthethings", "SQL Injection/"): "sqli",
    ("payloadsallthethings", "Directory Traversal/"): "path",
    ("payloadsallthethings", "Command Injection/"): "cmdi",
}
CRS_DIRS = {"REQUEST-942": "sqli", "REQUEST-932": "cmdi", "REQUEST-930": "path"}

PLACEHOLDER = re.compile(r"__\w+__|\{[A-Z_]{2,}\}|\{\{.*?\}\}")
# Command injection needs a way to chain or substitute a command. Text with none of these is not command injection.
SHELL_META = re.compile(r"[;|&`\n]|\$\(|%3b|%7c|%26|%60|%0a|%0d", re.I)
# technique = how the payload is written, never whether a rule catches it.
# Single percent-encoding counts as plain (same as the author-written set); these tricks count as evasion.
EVASION = re.compile(r"%25[0-9a-fA-F]{2}|%c0%|%e0%|%u[0-9a-fA-F]{4}|%00|/\*.*?\*/|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|[^\x00-\x7f]")


def technique(text):
    return "evasion" if EVASION.search(text) else "plain"


def skeleton(text, commix=False):
    """Collapse near-duplicates (traversal depth, numbers, random tokens) so they count once."""
    s = text
    if commix:
        s = re.sub(r"(?<![A-Za-z])[A-Z]{6}(?![A-Za-z])", "X", s)
    s = s.lower()
    s = re.sub(r"(?:(?:\.\.|%2e%2e|%252e%252e)(?:/|\\|%2f|%5c|%252f|%255c))+", "../", s)
    return re.sub(r"\d+", "0", s)


def unwrap(text, field):
    """The payload inside a wrapped query string (/api/v1/search?q=PAYLOAD). Used so wrapped and bare copies compare equal."""
    return text.split("?q=", 1)[1] if field == "resource" and "?q=" in text else (
        text.split("?name=", 1)[1] if field == "resource" and "?name=" in text else text)


def valid(text, cat=None):
    if re.match(r"#\s", text):  # comment line in a list
        return False
    if cat == "cmdi" and not SHELL_META.search(text):
        return False
    if not (MIN_LEN <= len(text) <= MAX_LEN) or PLACEHOLDER.search(text):
        return False
    return sum(1 for c in text if not c.isalnum() and not c.isspace()) >= MIN_SYMBOLS


def category_for(source, rel):
    for (src, prefix), cat in TXT_SOURCES.items():
        if src == source and rel.startswith(prefix):
            return cat
    return None


def txt_samples(source, path, cat, rng):
    rel = path.relative_to(RAW / source).as_posix()
    lines = [l.strip() for l in path.read_text(encoding="utf-8", errors="strict").splitlines()]
    lines = [l for l in lines if valid(l, cat)]
    commix = "commix" in rel
    seen, uniq = set(), []
    for l in lines:
        k = skeleton(l, commix)
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    rng.shuffle(uniq)
    cap = CAP_COMMIX if commix else CAP_TXT
    return [{"text": t, "field": None, "category": cat, "source": f"{source}:{rel}", "note": ""} for t in uniq[:cap]]


def crs_samples(path, cat, rng):
    rel = path.relative_to(RAW / "coreruleset").as_posix()
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return []
    cands, seen = [], set()
    for t in (doc or {}).get("tests", []) or []:
        for st in t.get("stages", []) or []:
            ids = (((st.get("output") or {}).get("log") or {}).get("expect_ids")) or []
            inp = st.get("input") or {}
            if not ids:
                continue
            uri, data = inp.get("uri"), inp.get("data")
            picks = []
            if isinstance(uri, str) and ("?" in uri or (cat == "path" and uri not in ("/", "/get", "/post"))):
                picks.append(("resource", uri))
            if isinstance(data, str) and data.strip():
                picks.append(("param", data.strip()))
            for field, text in picks:
                if not valid(text, cat):
                    continue
                k = skeleton(text)
                if k not in seen:
                    seen.add(k)
                    cands.append({"text": text, "field": field, "category": cat,
                                  "source": f"coreruleset:{rel}", "note": f"CRS test {t.get('test_id')} expects {ids}"})
    rng.shuffle(cands)
    return cands[:CAP_CRS]


def author_keys():
    keys = set()
    p = HERE / "data" / "corpus.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            if r["source"] == "author-written":
                keys.add(skeleton(unwrap(r["text"], r["field"])))
    return keys


def build():
    rng = random.Random(SEED)
    out = []
    for source in ("seclists", "payloadsallthethings"):
        for path in sorted((RAW / source).rglob("*.txt")):
            cat = category_for(source, path.relative_to(RAW / source).as_posix())
            if cat:
                out += txt_samples(source, path, cat, rng)
    for d in sorted((RAW / "coreruleset" / "tests" / "regression" / "tests").iterdir()):
        cat = next((c for pre, c in CRS_DIRS.items() if d.name.startswith(pre)), None)
        if cat:
            for path in sorted(d.glob("*.yaml")):
                out += crs_samples(path, cat, rng)

    # global dedupe (public vs public, and public vs the author-written set)
    taken, final = author_keys(), []
    for s in out:
        k = skeleton(s["text"])
        if k in taken:
            continue
        taken.add(k)
        final.append(s)

    n = 0
    rows = []
    for s in final:
        n += 1
        text, field = s["text"], s["field"]
        if field is None:  # plain payload line: alternate between a query string and a bare parameter, like the author set
            if n % 2:
                field, text = "resource", (f"/api/v1/files?name={text}" if s["category"] == "path" else f"/api/v1/search?q={text}")
            else:
                field = "param"
        rows.append({"id": f"P{n:04d}", "text": text, "field": field, "label": "malicious", "category": s["category"],
                     "technique": technique(s["text"]), "source": s["source"], "note": s["note"]})
    return rows


def main():
    rows = build()
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=True, sort_keys=True) for r in rows) + "\n", encoding="utf-8")
    from collections import Counter
    print("public samples:", len(rows))
    print("by category:", dict(Counter(r["category"] for r in rows)))
    print("by technique:", dict(Counter(r["technique"] for r in rows)))
    print("by source:", dict(Counter(r["source"].split(":")[0] for r in rows)))


if __name__ == "__main__":
    main()
