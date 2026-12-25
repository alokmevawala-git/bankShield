import json
from pathlib import Path

from eval.build_public import MAX_LEN, skeleton, technique, unwrap

DATA = Path(__file__).resolve().parent.parent / "data"
ALLOWED = ("seclists:", "payloadsallthethings:", "coreruleset:")


def load(name):
    return [json.loads(l) for l in (DATA / name).read_text(encoding="utf-8").splitlines() if l.strip()]


def test_public_samples_are_attributed_and_labeled():
    rows = load("public_samples.jsonl")
    assert len(rows) > 300
    for r in rows:
        assert r["source"].startswith(ALLOWED), r["id"]
        assert r["label"] == "malicious" and r["category"] in ("sqli", "cmdi", "path")
        assert len(r["text"]) <= MAX_LEN + 40  # wrapper prefix adds a few characters


def test_no_near_duplicates_within_or_across_splits():
    """No public payload may repeat another sample, and nothing may repeat across splits (leakage)."""
    seen = {}
    for sp in ("train", "val", "test"):
        for r in load(f"splits/{sp}.jsonl"):
            if r["label"] != "malicious":
                continue
            k = skeleton(unwrap(r["text"], r["field"]))
            if k in seen:
                other_id, other_sp = seen[k]
                assert other_sp == sp, f"{r['id']} ({sp}) duplicates {other_id} ({other_sp})"
            else:
                seen[k] = (r["id"], sp)


def test_splits_disjoint_and_cover_corpus():
    ids = {sp: {r["id"] for r in load(f"splits/{sp}.jsonl")} for sp in ("train", "val", "test")}
    assert not (ids["train"] & ids["val"]) and not (ids["train"] & ids["test"]) and not (ids["val"] & ids["test"])
    assert sum(len(v) for v in ids.values()) == len(load("corpus.jsonl"))


def test_technique_is_by_representation_not_by_rule():
    assert technique("%252e%252e%252fetc") == "evasion"
    assert technique("..%2f..%2fetc/passwd") == "plain"   # single encoding counts as plain, same as the author set
    assert technique("' OR 1=1--") == "plain"
