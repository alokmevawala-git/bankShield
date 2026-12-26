"""Evasion suite (P3.2): how often does a payload escape its rule once it is disguised?

    backend\\.venv-win\\Scripts\\python -m eval.evasion --out evasion_before.json

Every plain malicious sample of train+val is rewritten with each technique that applies to its category. The test
split is never read. Two rates per technique:
  miss rate    share of all rewritten payloads that the target rule misses
  escape rate  same, but only over payloads the rule catches undisguised, so it isolates the effect of the disguise
Benign samples are rewritten with the encodings as well, because ordinary clients also encode text.

Techniques are in two groups. "decodable" ones can be undone without evaluating anything, and are what the normalizer
is built for. "needs evaluation" ones are known gaps, kept here so the result does not only show what was designed for.
The same author wrote the techniques and the normalizer, so the first group is an upper bound, not an estimate of
real-world evasion.
"""
import argparse
import json
import re
from urllib.parse import quote

from eval.metrics import wilson
from eval.run_eval import RESULTS, RULES, fired, git_sha, load, verify_frozen

SPLITS = ("train", "val")
TARGET = {category: rule for rule, (category, _) in RULES.items()}


def _pct_all(s):
    return "".join(f"%{b:02X}" for b in s.encode("utf-8"))


def _layers(n):
    def f(s):
        for _ in range(n):
            s = quote(s, safe="")
        return s
    return f


def _split_words(sep):
    """Put sep after the first letter of every word of three or more letters."""
    return lambda s: re.sub(r"\b([A-Za-z])(?=[A-Za-z]{2})", lambda m: m[1] + sep, s)


def _spaces(new):
    return lambda s: s.replace(" ", new)


# Encodings apply to any category and to benign text.
ENCODINGS = {
    "url": _layers(1),
    "url_every_char": _pct_all,
    "url_double": _layers(2),
    "url_triple": _layers(3),
    "percent_u": lambda s: "".join(c if c.isalnum() or ord(c) > 0xFFFF else f"%u{ord(c):04X}" for c in s),
    "html_decimal": lambda s: "".join(c if c.isalnum() else f"&#{ord(c)};" for c in s),
    "html_hex_in_url": lambda s: quote("".join(c if c.isalnum() else f"&#x{ord(c):x};" for c in s), safe=""),
    "fullwidth": lambda s: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s),
}
# (technique, categories, function)
DECODABLE = [(name, ("sqli", "cmdi", "path"), fn) for name, fn in ENCODINGS.items()] + [
    ("zero_width", ("sqli", "cmdi", "path", "scanner"), _split_words("\u200b")),
    ("mixed_case", ("sqli", "path", "scanner"), lambda s: "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))),
    ("sql_comment_space", ("sqli",), _spaces("/**/")),
    ("sql_comment_split", ("sqli",), _split_words("/**/")),
    ("sql_newline", ("sqli",), _spaces("%0A")),
    ("shell_quotes", ("cmdi",), _split_words("''")),
    ("shell_backslash", ("cmdi",), _split_words("\\")),
    ("shell_ifs", ("cmdi",), _spaces("${IFS}")),
    ("path_double_slash", ("path",), lambda s: s.replace("/", "//")),
    ("path_dot_segment", ("path",), lambda s: s.replace("/", "/./")),
    ("path_overlong_utf8", ("path",), lambda s: s.replace(".", "%c0%ae").replace("/", "%c0%af")),
    ("path_semicolon", ("path",), lambda s: s.replace("../", "..;/")),
]
NEEDS_EVALUATION = [
    ("url_7_layers", ("sqli", "cmdi", "path"), _layers(7)),
    ("sql_char_quotes", ("sqli",), lambda s: re.sub(r"'(\w+)'", lambda m: "CONCAT(" + ",".join(f"CHAR({ord(c)})" for c in m[1]) + ")", s)),
    ("sql_and_or_symbols", ("sqli",), lambda s: re.sub(r"\bor\b", "||", re.sub(r"\band\b", "&&", s, flags=re.I), flags=re.I)),
    ("shell_empty_variable", ("cmdi",), _split_words("$@")),
    ("shell_wildcard", ("cmdi",), lambda s: re.sub(r"\b([A-Za-z]{2,})[A-Za-z]\b", r"\1?", s)),
    ("path_wildcard", ("path",), lambda s: re.sub(r"([A-Za-z])[A-Za-z]\b", r"\1?", s)),
    ("scanner_spaced", ("scanner",), lambda s: " ".join(s)),
]


def rewrite(sample, fn):
    """Disguise the payload only. In "/path?q=payload" the part before the value is left alone."""
    text = sample["text"]
    m = re.match(r"/[^?]*\?[^=]*=", text) if sample["field"] == "resource" else None
    head = m[0] if m else ""
    return {**sample, "text": head + fn(text[len(head):])}


def _rate(k, n):
    lo, hi = wilson(k, n)
    return {"missed": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": [lo, hi]}


def run():
    samples = [s for split in SPLITS for s in load(split)]
    plain = [s for s in samples if s["label"] == "malicious" and s["technique"] == "plain"]
    benign = [s for s in samples if s["label"] == "benign"]
    caught = {s["id"] for s in plain if TARGET[s["category"]] in fired(s)}
    out = {"undisguised": {}, "techniques": [], "groups": {}, "benign": []}
    for cat, rule in TARGET.items():
        ids = [s["id"] for s in plain if s["category"] == cat]
        out["undisguised"][cat] = _rate(sum(i not in caught for i in ids), len(ids))

    for group, techniques in (("decodable", DECODABLE), ("needs_evaluation", NEEDS_EVALUATION)):
        total = {}
        for name, cats, fn in techniques:
            for cat in cats:
                # A technique that leaves the text as it was does not apply to that sample.
                pairs = [(s, r) for s in plain if s["category"] == cat for r in [rewrite(s, fn)] if r["text"] != s["text"]]
                missed = {s["id"] for s, r in pairs if TARGET[cat] not in fired(r)}
                known = [s["id"] for s, _ in pairs if s["id"] in caught]
                row = {"group": group, "technique": name, "category": cat, "miss": _rate(len(missed), len(pairs)),
                       "escape": _rate(sum(i in missed for i in known), len(known))}
                out["techniques"].append(row)
                t = total.setdefault(cat, {"miss": [0, 0], "escape": [0, 0]})
                for k in ("miss", "escape"):
                    t[k][0] += row[k]["missed"]
                    t[k][1] += row[k]["n"]
        # Rewrites of one payload are not independent, so the pooled rates carry no interval.
        out["groups"][group] = {cat: {k: {"missed": a, "n": n, "rate": round(a / n, 4) if n else None} for k, (a, n) in t.items()}
                                for cat, t in total.items()}

    for name, fn in [("none", lambda s: s)] + list(ENCODINGS.items()):
        hits = [s["id"] for s in benign if fired(rewrite(s, fn))]
        lo, hi = wilson(len(hits), len(benign))
        out["benign"].append({"encoding": name, "flagged": len(hits), "n": len(benign), "fpr": round(len(hits) / len(benign), 4),
                              "ci95": [lo, hi], "ids": hits})
    return out


def print_report(res):
    def f(r): return "   n/a" if r["rate"] is None else f"{r['rate']:6.1%}"
    print("Undisguised miss rate:", {c: f(r).strip() for c, r in res["undisguised"].items()})
    print(f"\n{'group':17} {'technique':21} {'cat':8} {'n':>4} {'miss':>7} {'caught plain':>13} {'escape':>7}")
    for r in res["techniques"]:
        print(f"{r['group']:17} {r['technique']:21} {r['category']:8} {r['miss']['n']:>4} {f(r['miss']):>7} {r['escape']['n']:>13} {f(r['escape']):>7}")
    for g, cats in res["groups"].items():
        print(f"\nPooled {g}: " + ", ".join(f"{c} miss {f(t['miss']).strip()} escape {f(t['escape']).strip()}" for c, t in cats.items()))
    print("\nBenign flagged by any rule: " + ", ".join(f"{b['encoding']} {b['flagged']}/{b['n']}" for b in res["benign"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="result file name inside eval/results/")
    a = ap.parse_args()
    verify_frozen()
    res = run()
    res["meta"] = {"splits": list(SPLITS), "git_sha": git_sha(),
                   "note": "Synthetic rewrites of train+val payloads. Same author as the normalizer. Test split not read."}
    print_report(res)
    if a.out:
        (RESULTS / a.out).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
        print(f"\nSaved eval/results/{a.out}")


if __name__ == "__main__":
    main()
