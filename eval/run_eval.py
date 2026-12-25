"""Feed the labeled corpus through the REAL detection rules and report metrics.

Usage (from the repo root):
    backend\\.venv-win\\Scripts\\python -m eval.run_eval                 # train + val (default)
    backend\\.venv-win\\Scripts\\python -m eval.run_eval --splits train
    backend\\.venv-win\\Scripts\\python -m eval.run_eval --final         # includes the frozen test split

The frozen test split is refused unless --final is given. Never tune rules on it.
The four payload rules are stateless, so no database is needed.
"""
import argparse
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.models.telemetry import SecurityEvent  # noqa: E402
from app.detection.rules.sql_injection import evaluate_sql_injection  # noqa: E402
from app.detection.rules.rule_command_injection import evaluate_command_injection  # noqa: E402
from app.detection.rules.rule_path_traversal import evaluate_path_traversal  # noqa: E402
from app.detection.rules.rule_network_recon import evaluate_network_recon  # noqa: E402
from eval.hashing import split_sha256  # noqa: E402
from eval.metrics import summarize  # noqa: E402

DATA = ROOT / "eval" / "data" / "splits"
RESULTS = ROOT / "eval" / "results"
# rule name -> (corpus category it targets, rule function)
RULES = {
    "SQL_INJECTION_INDICATOR": ("sqli", evaluate_sql_injection),
    "COMMAND_INJECTION_EXPLOIT": ("cmdi", evaluate_command_injection),
    "PATH_TRAVERSAL_INDICATOR": ("path", evaluate_path_traversal),
    "NETWORK_RECON_SCANNER": ("scanner", evaluate_network_recon),
}


def load(split):
    p = DATA / f"{split}.jsonl"
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def verify_frozen():
    sums = json.loads((DATA / "SHA256SUMS.json").read_text())["sha256"]
    for s, expected in sums.items():
        got = split_sha256(DATA / f"{s}.jsonl")
        if got != expected:
            raise SystemExit(f"Split '{s}' changed since it was frozen (hash mismatch). Rebuild or restore it.")


def to_event(sample):
    f, t = sample["field"], sample["text"]
    if f == "resource":
        return SecurityEvent(source="web", event_type="web_request", source_ip="198.51.100.10", resource=t, metadata_json={})
    if f == "param":
        return SecurityEvent(source="web", event_type="web_request", source_ip="198.51.100.10",
                             resource="/api/v1/search", metadata_json={"param": t})
    return SecurityEvent(source="web", event_type="web_request", source_ip="198.51.100.10",
                         resource="/", metadata_json={"user_agent": t})


def fired(sample):
    ev = to_event(sample)
    return {name for name, (_, fn) in RULES.items() if fn(ev, None) is not None}


# "author" and "public" split the malicious samples by origin (benign samples are all author-written).
SUBSETS = (("all", lambda s: True), ("plain", lambda s: s["technique"] != "evasion"),
           ("evasion", lambda s: s["technique"] == "evasion"),
           ("author", lambda s: s["source"] == "author-written"), ("public", lambda s: s["source"] != "author-written"))


def evaluate(samples):
    benign = [s for s in samples if s["label"] == "benign"]
    results = {s["id"]: fired(s) for s in samples}
    out = {"n_samples": len(samples), "n_malicious": len(samples) - len(benign), "n_benign": len(benign), "rules": {}}
    errors = {"false_negatives": [], "false_positives": []}

    for name, (cat, _) in RULES.items():
        for subset, pred in SUBSETS:
            pos = [s for s in samples if s["category"] == cat and pred(s)]
            neg = benign if subset != "evasion" else []
            tp = sum(name in results[s["id"]] for s in pos)
            fn = len(pos) - tp
            fp = sum(name in results[s["id"]] for s in neg)
            tn = len(neg) - fp
            row = summarize(tp, fp, fn, tn)
            if subset == "evasion":
                row.pop("false_positive_rate"); row.pop("fpr_ci95")
            out["rules"].setdefault(name, {})[subset] = row
        for s in samples:
            hit = name in results[s["id"]]
            if s["category"] == cat and not hit:
                errors["false_negatives"].append({"rule": name, "id": s["id"], "technique": s["technique"], "text": s["text"]})
            if s["label"] == "benign" and hit:
                errors["false_positives"].append({"rule": name, "id": s["id"], "text": s["text"], "note": s["note"]})

    # any-rule view: is a malicious sample caught by at least one rule? is a benign sample flagged by any?
    mal = [s for s in samples if s["label"] == "malicious"]
    for subset, pred in SUBSETS:
        m = [s for s in mal if pred(s)]
        tp = sum(bool(results[s["id"]]) for s in m)
        fp = sum(bool(results[s["id"]]) for s in benign) if subset != "evasion" else 0
        tn = len(benign) - fp if subset != "evasion" else 0
        row = summarize(tp, fp, len(m) - tp, tn)
        if subset == "evasion":
            row.pop("false_positive_rate"); row.pop("fpr_ci95")
        out.setdefault("any_rule", {})[subset] = row
    return out, errors


def git_sha():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def print_table(res, title):
    print(f"\n=== {title}: {res['n_samples']} samples ({res['n_malicious']} malicious, {res['n_benign']} benign) ===")
    print(f"{'rule':28} {'subset':8} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'prec':>6} {'recall':>7} {'F1':>6} {'FPR':>6}")
    def f(x): return "  n/a " if x is None else f"{x:6.3f}"
    blocks = list(res["rules"].items()) + [("ANY RULE", res["any_rule"])]
    for name, subs in blocks:
        for sub in ("all", "plain", "evasion", "author", "public"):
            r = subs[sub]
            print(f"{name:28} {sub:8} {r['tp']:>3} {r['fp']:>3} {r['fn']:>3} {r['tn']:>3} {f(r['precision'])} {f(r['recall']):>7} {f(r['f1'])} {f(r.get('false_positive_rate'))}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--splits", nargs="+", default=["train", "val"])
    ap.add_argument("--final", action="store_true", help="include the frozen test split (final run only)")
    ap.add_argument("--out", default=None, help="result file name inside eval/results/")
    a = ap.parse_args()
    verify_frozen()
    splits = list(a.splits)
    if a.final:
        splits = ["train", "val", "test"] if a.splits == ["train", "val"] else splits
    if "test" in splits and not a.final:
        raise SystemExit("Refusing to touch the frozen test split without --final.")
    samples = [s for sp in splits for s in load(sp)]
    res, errs = evaluate(samples)
    res["meta"] = {"splits": splits, "git_sha": git_sha(), "python": sys.version.split()[0],
                   "split_sha256": json.loads((DATA / "SHA256SUMS.json").read_text())["sha256"],
                   "note": "Rules evaluated directly (stateless payload rules, no database). Malicious samples: author-written plus public (SecLists, PayloadsAllTheThings, OWASP CRS, source-asserted labels). ALL benign samples are author-written. See DATA_SOURCES.md."}
    print_table(res, "+".join(splits))
    if a.out:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / a.out).write_text(json.dumps(res, indent=2) + "\n")
        (RESULTS / a.out.replace(".json", "_errors.json")).write_text(json.dumps(errs, indent=2) + "\n")
        print(f"\nSaved eval/results/{a.out} and the error list.")


if __name__ == "__main__":
    main()
