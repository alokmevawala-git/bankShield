import pytest

from lab import holdout
from lab.multiseed import in_batches, run_one, t_interval


def test_all_means_development_set_only():
    ids = holdout.resolve(["all"])
    assert set(holdout.HELD_OUT) == {"C2", "C4"} and not set(ids) & set(holdout.HELD_OUT) and "C1" in ids


def test_development_stream_is_the_one_the_baseline_used():
    assert holdout.development_ids() == ["C1", "C3", "C5", "C6", "S1", "S2", "S3", "S4", "S5"]
    assert holdout.resolve(["C7"]) == ["C7"]


def test_held_out_needs_flag_and_runs_alone():
    with pytest.raises(ValueError, match="held out"):
        holdout.resolve(["C2"])
    with pytest.raises(ValueError, match="on their own"):
        holdout.resolve(["C1", "C4"], include_held_out=True)
    assert holdout.resolve(["C2", "C4"], include_held_out=True) == ["C2", "C4"]


def test_held_out_scenarios_are_unchanged():
    holdout.verify_frozen()


def test_t_interval_known_value_and_no_variation():
    r = t_interval([0.4, 0.5, 0.6])  # sd 0.1, half width 4.303 * 0.1 / sqrt(3) = 0.2484
    assert r["mean"] == 0.5 and r["ci95"] == [0.2516, 0.7484]
    assert t_interval([0.0] * 10) == {"mean": 0.0, "ci95": None}


def test_run_is_reproducible():
    job = ("development", ["S1", "S2"], "fast", 3, 1.0)
    assert run_one(job) == run_one(job)


def test_batches_keep_the_order_and_finish():
    assert in_batches(abs, list(range(-11, 0)), 2) == list(range(11, 0, -1))  # two batches of 8 and 3
