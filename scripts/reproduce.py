"""Repeats the experiments that may be repeated and compares them with the stored results. Never writes into a results folder.

  backend\\.venv-win\\Scripts\\python scripts\\reproduce.py          quick, a few minutes: payload rules, disguised payloads,
                                                                 the lab with 10 seeds, and every stored report from its stored numbers
  backend\\.venv-win\\Scripts\\python scripts\\reproduce.py --full   also correlation, accumulated risk, significance tests, adaptive attackers

New results go to lab/out/reproduce (not in Git). The final runs are used up and are NOT repeated, see LEFT_OUT.
Exit code 0: everything is the same as stored, except for the parts in KNOWN. 1: something else differs, and the report says what.
"""
import argparse
import contextlib
import hashlib
import importlib
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
LAB, EVAL, OUT = ROOT / "lab" / "results", ROOT / "eval" / "results", ROOT / "lab" / "out" / "reproduce"
SKIP = {"git_sha", "code", "meta", "args"}  # which version and computer made the result, not the result
LEFT_OUT = """Left out on purpose. These were single final runs on data that no rule had seen; a second run would no longer be a fair test:
  held-out campaigns C2 and C4 (p8_held_out, multiseed_p8_final), new attacks H1 to H6 (p8_correlation_v2_final),
  the test split (p8_final_test), public web traffic (wcp_false_alarms), AIT-ADS scenarios (ait_ads_final, ait_ads_risk_final).
Their tables are only calculated again from the stored single results.
Also left out: the load test (scripts/load_test.py, needs the computer for itself) and the live attacks (isolated VM only)."""

# name: module, its arguments, files it writes, folder of the stored ones, new name -> stored name, files it needs first
QUICK = {
    "payload rules, train and validation texts": ("eval.run_eval", ["--out", "p8_path.json"], ["p8_path.json", "p8_path_errors.json"], EVAL, []),
    "disguised payloads": ("eval.evasion", ["--out", "evasion_p8_path.json"], ["evasion_p8_path.json"], EVAL, []),
    "lab, development attacks, 10 seeds": ("lab.multiseed", ["--name", "p8"], ["multiseed_p8.json"], LAB, []),
}
FULL = {
    "correlation, settings": ("lab.correlation_eval", ["tune"], ["correlation_tuning.json"], LAB, []),
    "correlation, RQ1": ("lab.correlation_eval", ["final"], ["correlation.json"], LAB, []),
    "accumulated risk, settings": ("lab.risk_eval", ["tune"], ["risk_tuning.json"], LAB, []),
    "accumulated risk, RQ2": ("lab.risk_eval", ["final"], ["risk.json"], LAB, ["risk_tuning.json"]),
    "significance tests and sweep": ("eval.significance", [], ["p8_significance.json", "p8_sweep.json"], LAB, ["risk_tuning.json", "risk.json", "correlation.json"]),
    "attackers who adapt": ("lab.p8_eval", ["adaptive"], ["p8_adaptive.json"], LAB, ["risk_tuning.json"]),
    "correlation version 2, development attacks": ("lab.correlation_v2", ["develop"], ["p8_correlation_v2_develop.json"], LAB, []),
}

# Parts whose stored file was made before a rule was corrected and is kept as the record of that choice.
KNOWN = {"correlation, settings": "chosen before one detection rule was corrected (G47 in improvement/PROGRESS.md) and not chosen again. "
                                  "Compare the table by eye: 2 shared entities stay the best choice, 48 h and 72 h are equal"}


def differences(old, new, where=""):
    """Every value that is not the same, as (place, stored, new)."""
    if isinstance(old, dict) and isinstance(new, dict):
        return [d for k in sorted(set(old) | set(new), key=str) if k not in SKIP
                for d in differences(old.get(k, "missing"), new.get(k, "missing"), f"{where}/{k}")]
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        return [d for i, (a, b) in enumerate(zip(old, new)) for d in differences(a, b, f"{where}/{i}")]
    numbers = all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (old, new))
    same = abs(old - new) <= 1e-9 * max(1, abs(old)) if numbers else old == new
    return [] if same else [(where, old, new)]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint():
    return {p: hashlib.sha256(p.read_bytes()).hexdigest() for folder in (LAB, EVAL) for p in folder.iterdir() if p.is_file()}


def run_step(number, name, step, folder):
    """One experiment. Its module writes into our folder instead of the results folder."""
    module, args, files, stored, needs = step
    here = folder / f"{number:02d}"
    here.mkdir(parents=True)
    for f in needs:
        made = sorted(folder.glob(f"*/{f}"))  # the new one of an earlier step, else the stored one
        shutil.copy(made[-1] if made else stored / f, here / f)
    m = importlib.import_module(module)
    m.RESULTS = here
    if hasattr(m, "CHARTS"):
        m.CHARTS = here
    argv, sys.argv = sys.argv, [module, *args]
    try:
        with open(here / "log.txt", "w", encoding="utf-8") as log, contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            m.main()
    finally:
        sys.argv = argv
    return [(f, *d) for f in files for d in differences(read(stored / f), read(here / f))]


def reports():
    """The tables of the stored reports, calculated again from the stored single results: (file, new text)."""
    from eval import significance
    from lab import correlation_eval, correlation_v2, p8_eval
    sys.path.insert(0, str(ROOT / "eval"))
    import ait_ads_eval
    import ait_ads_risk
    data = {n: read(LAB / f"{n}.json") for n in ("correlation", "risk", "p8_adaptive", "p8_held_out", "p8_correlation_v2_final", "p8_correlation_v2_develop")}
    c = data["correlation"]
    yield LAB / "correlation.md", correlation_eval.final(c["runs"], list(c["methods"]), c["seeds"])
    yield LAB / "p8_significance.md", significance.test_report(significance.families(c, data["risk"]))[0]
    for name in ("p8_adaptive", "p8_held_out"):
        rows = data[name]["rows"]
        yield LAB / f"{name}.md", p8_eval.report(rows, list(dict.fromkeys(r[1] for r in rows)), data[name]["seeds"])
    yield LAB / "p8_correlation_v2_final.md", correlation_v2.final_report(data["p8_correlation_v2_final"]["rows"])
    d = data["p8_correlation_v2_develop"]
    yield LAB / "p8_correlation_v2_develop.md", correlation_v2.develop_report(d["rows"], d["methods"])
    for name, module in (("ait_ads_final", ait_ads_eval), ("ait_ads_risk_final", ait_ads_risk)):
        a = read(EVAL / f"{name}.json")
        yield EVAL / f"{name}.md", module.report(a["results"], a["scenarios"])


def check_reports():
    bad = []
    for path, lines in reports():
        new = lines if isinstance(lines, str) else "\n".join(lines)
        stored = set(path.read_text(encoding="utf-8").splitlines())
        bad += [(path.name, "line", "not in the stored report", line) for line in new.splitlines() if line.startswith("|") and line not in stored]
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--full", action="store_true", help="also the long experiments")
    a = ap.parse_args()
    before, folder, results = fingerprint(), OUT / time.strftime("%Y%m%d-%H%M%S"), {}
    print(LEFT_OUT + "\n", flush=True)

    def show(name, work):
        start = time.monotonic()
        diffs = work()
        results[name] = diffs
        known = KNOWN.get(name) if diffs else None
        print(f"[{'same' if not diffs else 'known difference' if known else 'DIFFERENT'}] {name} ({time.monotonic() - start:.0f} s)", flush=True)
        if known:
            print(f"    {len(diffs)} values: {known}")
            return
        for d in diffs[:5]:
            print("   ", *d)
        if len(diffs) > 5:
            print(f"    and {len(diffs) - 5} more")

    show("tables of the stored reports, from their stored numbers", check_reports)
    for i, (name, step) in enumerate({**QUICK, **(FULL if a.full else {})}.items(), 1):
        show(name, lambda i=i, name=name, step=step: run_step(i, name, step, folder))
    if fingerprint() != before:
        raise SystemExit("A stored result file changed during the run. That must never happen; compare with Git.")
    (folder / "report.json").write_text(json.dumps(results, indent=1, default=str) + "\n", encoding="utf-8")
    wrong = [n for n, d in results.items() if d and n not in KNOWN]
    print(f"\n{sum(not d for d in results.values())} of {len(results)} parts give the stored results. New files: {folder.relative_to(ROOT)}")
    raise SystemExit(1 if wrong else 0)


if __name__ == "__main__":
    main()
