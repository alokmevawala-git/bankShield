import pytest

from lab import correlation_v2 as v2, holdout
from lab.generate import build_stream


def test_new_attacks_are_frozen(tmp_path, monkeypatch):
    assert [a["id"] for a in holdout.v2_attacks()] == ["H1", "H2", "H3", "H4", "H5", "H6"]
    for f in holdout.V2_DIR.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    with open(tmp_path / "H4_customer_launders.yaml", "a") as f:
        f.write("# changed")
    monkeypatch.setattr(holdout, "V2_DIR", tmp_path)
    with pytest.raises(RuntimeError):
        holdout.v2_attacks()


def test_new_attacks_stay_out_of_development(monkeypatch):
    assert not {"H1", "H2", "H3", "H4", "H5", "H6", "D1", "D2"} & set(holdout.development_ids())
    assert v2.NEW not in v2.NAMES
    monkeypatch.setattr("sys.argv", ["correlation_v2", "final"])
    with pytest.raises(SystemExit):
        v2.main()


def test_every_development_stream_can_be_built(monkeypatch):
    monkeypatch.setattr(v2, "group", lambda events, labels, methods: len(events))
    assert all(v2.one((n, "fast", 1, {}))[3] > 50 for n in v2.NAMES)


def test_bank_cases_hold_attacks_and_ordinary_payments():
    _, labels = build_stream([v2.load_scenario(p) for p in sorted(v2.DEV.glob("*.yaml"))], "fast", 1)
    assert {lab["campaign_id"] for lab in labels.values() if lab["attack"]} == {"D1", "D2"}
    assert {"large-purchase", "owner"} <= {lab.get("kind") for lab in labels.values()}


def test_final_methods_are_the_two_versions_of_the_engine():
    methods = v2.final_methods()
    assert not methods[v2.V1]["split_owner"] and methods[v2.V1]["use_tactic_order"]
    assert methods[v2.V2]["split_owner"] and not methods[v2.V2]["use_tactic_order"]
