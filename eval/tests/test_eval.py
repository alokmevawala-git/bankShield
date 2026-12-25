import json
from pathlib import Path

import pytest

from eval import run_eval
from eval.hashing import split_sha256
from eval.metrics import summarize, wilson

SPLITS = Path(run_eval.DATA)


def _load(s):
    return run_eval.load(s)


def test_splits_are_disjoint_and_complete():
    ids = {s: {r["id"] for r in _load(s)} for s in ("train", "val", "test")}
    assert not (ids["train"] & ids["val"]) and not (ids["train"] & ids["test"]) and not (ids["val"] & ids["test"])
    total = sum(len(v) for v in ids.values())
    corpus = [json.loads(l) for l in (SPLITS.parent / "corpus.jsonl").read_text().splitlines() if l.strip()]
    assert total == len(corpus)


def test_split_ratio_close_to_60_20_20():
    n = {s: len(_load(s)) for s in ("train", "val", "test")}
    total = sum(n.values())
    assert abs(n["train"] / total - 0.6) < 0.05
    assert abs(n["val"] / total - 0.2) < 0.05


def test_frozen_hashes_match():
    run_eval.verify_frozen()


def test_hash_ignores_line_endings_but_not_content(tmp_path):
    for name, data in (("lf", b"a\nb\n"), ("crlf", b"a\r\nb\r\n"), ("changed", b"a\nc\n")):
        (tmp_path / name).write_bytes(data)
    assert split_sha256(tmp_path / "lf") == split_sha256(tmp_path / "crlf") != split_sha256(tmp_path / "changed")


def test_every_malicious_category_present_in_every_split():
    for s in ("train", "val", "test"):
        cats = {r["category"] for r in _load(s) if r["label"] == "malicious"}
        assert cats == {"sqli", "cmdi", "path", "scanner"}, (s, cats)


def test_metrics_basic():
    r = summarize(tp=8, fp=2, fn=2, tn=88)
    assert r["precision"] == 0.8 and r["recall"] == 0.8 and r["f1"] == 0.8
    assert r["false_positive_rate"] == round(2 / 90, 4)
    lo, hi = wilson(8, 10)
    assert 0.4 < lo < 0.8 < hi < 1.0
    assert wilson(0, 0) == (None, None)


def test_runner_refuses_test_split_without_final(monkeypatch):
    monkeypatch.setattr("sys.argv", ["run_eval", "--splits", "test"])
    with pytest.raises(SystemExit):
        run_eval.main()
